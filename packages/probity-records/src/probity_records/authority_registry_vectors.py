"""Conformance vectors for the conformance registry's proof format (``authority_registry``).

Each vector is ``{"id", "description", "input", "expected"}``. ``input`` is ``{"bundle", "policy", "trust_root",
"operator_keys", "pinned", "t_min", "t_max"}``: ``bundle`` the proof bundle as a JSON value (a verifier reads its RFC
8785 bytes), ``policy`` the c2sp.org/tlog-policy text, ``trust_root`` an ``authority-trust-root/0.1`` document,
``operator_keys`` key id to base64 raw Ed25519 key, ``pinned`` null or ``{"origin", "size", "root"}`` (root in
base64), ``t_min`` and ``t_max`` the interval under review, and ``require`` the grade the caller requires
(``in_force`` for a bundle that carries the log, ``published`` otherwise). ``expected`` is
``{"verdict": "pass", "grade"}`` or ``{"verdict": "fail", "code"}``.

A listing's ``supersedes`` and a withdrawal's ``target`` name a statement by its digest, the sha256 of its RFC 8785
bytes (``statement_digest``), never by a leaf hash.

The expectations are declared here, one per vector, from the format's rules; they are never read back from the
verifier. Keys derive from fixed seeds and every timestamp is fixed, so the file is byte-identical on every run.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable, Sequence
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import witness
from .authority_registry import (
    BUNDLE_TYPE,
    ED25519_ORDER,
    PAYLOAD_TYPE,
    STATEMENT_TYPE,
    envelope,
    leaf_bytes,
    pae,
)
from .core import canonical, unb64

ORIGIN = "registry.example/authority-conformance"
WITNESS_TIME = 1_795_000_000  # 2026-11-17, seconds since the epoch, as c2sp.org/tlog-cosignature dates
T_MIN, T_MAX = "2026-11-20T10:09:59.500000Z", "2026-11-20T10:10:00.500000Z"


def _key(seed: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"authority-registry-vectors/{seed}".encode()).digest())


def _raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


def _kid(key: Ed25519PrivateKey) -> str:
    return hashlib.sha256(_raw(key)).hexdigest()


LOG, ROGUE_LOG = _key("log"), _key("rogue-log")
WITNESSES = {name: _key(f"witness-{name}") for name in ("w1", "w2", "w3")}
GW, TOOL, OTHER, OPERATOR, STRANGER = (_key(n) for n in ("gw", "tool", "other", "operator", "stranger"))
COMPONENTS = {"gw": (GW, "gateway", "gw:main"), "tool": (TOOL, "tool", "tool:shell"),
              "other": (OTHER, "gateway", "gw:other")}


def sdigest(leaf: bytes) -> str:
    """The statement digest of the statement a leaf carries: the sha256 of its payload bytes, which are RFC 8785."""
    import json

    return hashlib.sha256(unb64(json.loads(leaf)["payload"])).hexdigest()


# A second, equally valid Ed25519 signature over the same bytes (RFC 8032 with another nonce), so a vector can hold
# two envelopes of one statement that differ in their signature alone. The deterministic signer cannot make one.
_P = 2**255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P


def _recover_x(y: int) -> int:
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    return _P - x if x & 1 else x


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _recover_x(_GY)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _mul(s: int, p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p, s = _add(p, p), s >> 1
    return q


def _point_bytes(p: tuple[int, int, int, int]) -> bytes:
    zi = pow(p[2], _P - 2, _P)
    x, y = p[0] * zi % _P, p[1] * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def hedged_sign(key: Ed25519PrivateKey, message: bytes, salt: bytes) -> bytes:
    """An Ed25519 signature by ``key`` over ``message`` whose nonce also hashes ``salt``: valid, and not the one the
    deterministic signer makes."""
    h = hashlib.sha512(key.private_bytes_raw()).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    r = int.from_bytes(hashlib.sha512(salt + h[32:] + message).digest(), "little") % ED25519_ORDER
    big_r = _point_bytes(_mul(r, _G))
    k = int.from_bytes(hashlib.sha512(big_r + _raw(key) + message).digest(), "little") % ED25519_ORDER
    return big_r + ((r + k * a) % ED25519_ORDER).to_bytes(32, "little")


def resigned(leaf: bytes, key: Ed25519PrivateKey, salt: bytes = b"second") -> bytes:
    """The same statement under a second valid signature by the same key: one statement digest, another leaf."""
    import json

    env = json.loads(leaf)
    body = unb64(env["payload"])
    env["signatures"][0]["sig"] = base64.b64encode(hedged_sign(key, pae(env["payloadType"], body), salt)).decode()
    return leaf_bytes(env)


def policy() -> str:
    lines = [f"log {witness.log_vkey(ORIGIN, LOG)}"]
    lines += [f"witness {n} {witness.VerifierKey.cosignature_v1(n, k.public_key()).encode()}"
              for n, k in WITNESSES.items()]
    return "\n".join([*lines, "group g 2 w1 w2 w3", "quorum g"]) + "\n"


def trust_root(**changes: Any) -> dict[str, Any]:
    keys = []
    for name, (key, kind, component) in COMPONENTS.items():
        if changes.get("drop") == name:
            continue
        entry = {"component_id": component, "key_id": _kid(key), "kind": changes.get(f"{name}_kind", kind),
                 "public_key_b64": base64.b64encode(_raw(key)).decode(), "valid_from": "2026-11-01T00:00:00Z",
                 "valid_until": changes.get("valid_until", "2026-12-31T23:59:59Z")}
        keys.append(entry)
    return {"_type": "authority-trust-root/0.1", "keys": keys}


def listing(who: str, *, supersedes: str | None = None, valid_from: str = "2026-11-01T00:00:00Z",
            valid_until: str = "2026-12-31T00:00:00Z", registry: str = ORIGIN, version: str = "1.0.0",
            signer: Ed25519PrivateKey | None = None) -> bytes:
    key, kind, component = COMPONENTS[who]
    statement = {
        "_type": STATEMENT_TYPE, "kind": "listing", "registry": registry,
        "subject": {"component_kind": kind, "component_id": component, "key_id": _kid(key),
                    "public_key_b64": base64.b64encode(_raw(key)).decode()},
        "implementation": {"name": f"reference-{kind}", "version": version,
                           "artifact_digest": hashlib.sha256(f"artifact/{who}/{version}".encode()).hexdigest()},
        "conformance": {"suite_id": "control-receipt-vectors/0.1",
                        "suite_digest": hashlib.sha256(b"suite").hexdigest(), "verifier_id": "verify-authority/0.1",
                        "verifier_sha256": hashlib.sha256(b"verifier").hexdigest(),
                        "evidence_digest": hashlib.sha256(f"evidence/{who}/{version}".encode()).hexdigest()},
        "valid_from": valid_from, "valid_until": valid_until, "supersedes": supersedes}
    env = envelope(statement, signer or key, _raw(key))
    if signer is not None:  # signed by another key, under the subject's key id: the signature cannot verify
        env["signatures"][0]["keyid"] = _kid(key)
    return leaf_bytes(env)


def withdrawal(target: bytes, signer: Ed25519PrivateKey, *, reason: str = "retired",
               effective_from: str = "2026-11-15T00:00:00Z") -> bytes:
    statement = {"_type": STATEMENT_TYPE, "kind": "withdrawal", "registry": ORIGIN,
                 "target": sdigest(target), "reason": reason, "effective_from": effective_from}
    return leaf_bytes(envelope(statement, signer, _raw(signer)))


#: The three forms of a registry statement this reader cannot read: another version of the payload type, another
#: member of the statement family under the supported payload type, and a kind other than listing or withdrawal.
UNKNOWN_FORMS: dict[str, tuple[str, dict[str, Any]]] = {
    "version": ("application/vnd.authority-registry-statement+json;version=0.2",
                {"_type": "authority-registry-statement/0.2", "kind": "listing", "registry": ORIGIN}),
    "type": (PAYLOAD_TYPE, {"_type": "authority-registry-statement/0.2", "kind": "listing", "registry": ORIGIN}),
    "kind": (PAYLOAD_TYPE, {"_type": STATEMENT_TYPE, "kind": "revocation", "registry": ORIGIN}),
}


def signed_leaf(payload_type: str, statement: dict[str, Any], signer: Ed25519PrivateKey,
                keyid: str | None = None) -> bytes:
    """A leaf in the one envelope spelling, signed by ``signer`` over the PAE of exactly ``payload_type``."""
    body = canonical(statement)
    sig = signer.sign(pae(payload_type, body))
    return leaf_bytes({"payloadType": payload_type, "payload": base64.b64encode(body).decode(),
                       "signatures": [{"keyid": keyid or _kid(signer), "sig": base64.b64encode(sig).decode()}]})


def malformed(leaf: bytes, path: Sequence[str], value: Any, signer: Ed25519PrivateKey) -> bytes:
    """The statement of ``leaf`` with the member at ``path`` set to ``value``, signed again by ``signer``."""
    import json

    statement = json.loads(unb64(json.loads(leaf)["payload"]))
    *parents, last = path
    target = statement
    for name in parents:
        target = target[name]
    target[last] = value
    return signed_leaf(PAYLOAD_TYPE, statement, signer)


def unknown_statement(signer: Ed25519PrivateKey, form: str = "version") -> bytes:
    payload_type, statement = UNKNOWN_FORMS[form]
    return signed_leaf(payload_type, statement, signer)


def rekeyed(leaf: bytes, keyid: str) -> bytes:
    """The same envelope with its unsigned ``keyid`` changed: same signed bytes, another leaf hash."""
    import json

    env = json.loads(leaf)
    env["signatures"][0]["keyid"] = keyid
    return leaf_bytes(env)


def checkpoint(leaves: Sequence[bytes], *, cosigners: Sequence[str] = ("w1", "w2"),
               log: Ed25519PrivateKey = LOG) -> tuple[str, witness.Checkpoint]:
    cp = witness.Checkpoint(ORIGIN, len(leaves), witness.root([witness.leaf_hash(x) for x in leaves]))
    text = cp.text()
    sigs = [witness.log_signature(text, ORIGIN, log)]
    sigs += [witness.cosign(text, n, WITNESSES[n], WITNESS_TIME) for n in cosigners]
    return witness.Note(text, tuple(sigs)).encode(), cp


def bundle(leaves: Sequence[bytes], index: int, *, full: bool = True, log: Sequence[bytes] | None = None,
           consistency: Sequence[bytes] | None = None, cosigners: Sequence[str] = ("w1", "w2"),
           log_key: Ed25519PrivateKey = LOG,
           mangle: Callable[[list[bytes]], list[bytes]] | None = None) -> dict[str, Any]:
    note, _ = checkpoint(leaves, cosigners=cosigners, log=log_key)
    path = witness.inclusion_proof(index, [witness.leaf_hash(x) for x in leaves])
    if mangle is not None:
        path = mangle(path)
    proof = witness.TlogProof(index, tuple(path), note).encode()
    out: dict[str, Any] = {"_type": BUNDLE_TYPE,
                           "inclusion": {"proof": proof, "leaf": base64.b64encode(leaves[index]).decode()}}
    if full:
        out["log"] = [base64.b64encode(x).decode() for x in (leaves if log is None else log)]
    if consistency is not None:
        out["consistency"] = {"proof": [base64.b64encode(h).decode() for h in consistency]}
    return out


def pinned_of(leaves: Sequence[bytes]) -> dict[str, Any]:
    _, cp = checkpoint(leaves)
    return {"origin": cp.origin, "size": cp.size, "root": base64.b64encode(cp.root).decode()}


def consistency(old: Sequence[bytes], new: Sequence[bytes]) -> list[bytes]:
    return witness.consistency_proof(len(old), [witness.leaf_hash(x) for x in new])


def _case(vid: str, description: str, b: dict[str, Any], expected: dict[str, Any], *,
          trust: dict[str, Any] | None = None, pinned: dict[str, Any] | None = None, t_min: str = T_MIN,
          t_max: str = T_MAX) -> dict[str, Any]:
    return {"id": vid, "description": description, "expected": expected,
            "input": {"bundle": b, "policy": policy(), "trust_root": trust or trust_root(),
                      "operator_keys": {_kid(OPERATOR): base64.b64encode(_raw(OPERATOR)).decode()},
                      "pinned": pinned, "t_min": t_min, "t_max": t_max,
                      "require": "in_force" if "log" in b else "published"}}


def _pass(grade: str) -> dict[str, Any]:
    return {"verdict": "pass", "grade": grade}


def _fail(code: str) -> dict[str, Any]:
    return {"verdict": "fail", "code": code}


def vectors() -> list[dict[str, Any]]:
    gw, tool, other = listing("gw"), listing("tool"), listing("other")
    two, three = [gw, tool], [gw, tool, other]
    gw_late = listing("gw", supersedes=sdigest(gw), valid_from="2026-11-25T00:00:00Z",
                      version="1.1.0")
    gw_early = listing("gw", supersedes=sdigest(gw), valid_from="2026-11-15T00:00:00Z",
                       version="1.1.0")
    w_subject = withdrawal(gw, GW)
    w_operator = withdrawal(gw, OPERATOR, reason="nonconformant")
    wrong_root = [gw, other]
    return [
        _case("REG-01", "inclusion only: a listing under a cosigned checkpoint; lifecycle is testimony",
              bundle(two, 0, full=False), _pass("published")),
        _case("REG-02", "full log: one listing, no later statement", bundle(two, 0), _pass("in_force")),
        _case("REG-03", "full log: consistency from an older pinned checkpoint to the bundle's",
              bundle(three, 0, consistency=consistency(two, three)), _pass("in_force"), pinned=pinned_of(two)),
        _case("REG-04", "full log: a withdrawal effective after T; the listing holds over T",
              bundle([gw, withdrawal(gw, GW, effective_from="2026-11-25T00:00:00Z")], 0), _pass("in_force")),
        _case("REG-05", "full log: a superseding listing whose valid_from is after T",
              bundle([gw, gw_late], 0), _pass("in_force")),
        _case("REG-06", "full log: a byte-identical replay later in the log has no effect",
              bundle([gw, tool, gw], 0), _pass("in_force")),
        _case("REG-07", "full log: a listing under another key that names this key's head as supersedes has no effect",
              bundle([gw, listing("other", supersedes=sdigest(gw))], 0), _pass("in_force")),
        _case("REG-08", "full log: a withdrawal of another key's listing does not count against this one",
              bundle([gw, other, withdrawal(other, OTHER, effective_from="2026-11-10T00:00:00Z")], 0),
              _pass("in_force")),
        _case("REG-09", "two-of-three witness quorum met by w2 and w3",
              bundle(two, 0, full=False, cosigners=("w2", "w3")), _pass("published")),
        _case("REG-10", "the pinned checkpoint equals the bundle's: same size, same root, empty proof",
              bundle(two, 0, consistency=[]), _pass("in_force"), pinned=pinned_of(two)),
        _case("REG-11", "the audit path does not lead to the checkpoint root",
              bundle(two, 0, mangle=lambda p: [hashlib.sha256(b"x").digest()] * len(p)),
              _fail("proof_inclusion_invalid")),
        _case("REG-12", "the checkpoint misses the witness quorum (one of two)",
              bundle(two, 0, cosigners=("w1",)), _fail("witness_quorum_not_met")),
        _case("REG-13", "the checkpoint is signed by a log key the policy does not hold",
              bundle(two, 0, log_key=ROGUE_LOG), _fail("checkpoint_log_signature_missing")),
        _case("REG-14", "the listing is signed by another key under its subject's key id",
              bundle([listing("gw", signer=TOOL), tool], 0, full=False), _fail("listing_signature_invalid")),
        _case("REG-15", "the pinned checkpoint and the bundle's have one size and two roots",
              bundle(two, 0, consistency=[]), _fail("registry_checkpoint_fork"), pinned=pinned_of(wrong_root)),
        _case("REG-16", "the reviewer pins a checkpoint and the bundle carries no consistency part",
              bundle(three, 0), _fail("registry_consistency_missing"), pinned=pinned_of(two)),
        _case("REG-17", "the bundle's checkpoint is smaller than the pinned one",
              bundle(two, 0, consistency=[]), _fail("registry_checkpoint_stale"), pinned=pinned_of(three)),
        _case("REG-18", "the log omits a leaf and does not hash to the checkpoint root",
              bundle(two, 0, log=[gw]), _fail("registry_log_root_mismatch")),
        _case("REG-19", "full log: a withdrawal signed by the subject key, effective before T",
              bundle([gw, w_subject], 0), _fail("listing_withdrawn")),
        _case("REG-20", "full log: a withdrawal before a replayed copy of the listing; the bundle points at the copy",
              bundle([gw, w_subject, gw], 2), _fail("listing_withdrawn")),
        _case("REG-21", "full log: a superseding listing whose valid_from is before T",
              bundle([gw, gw_early], 0), _fail("listing_superseded")),
        _case("REG-22", "full log: a withdrawal by an unauthorized key has no effect; a valid operator withdrawal "
                        "effective before T ends the listing",
              bundle([gw, withdrawal(gw, STRANGER, effective_from="2026-11-02T00:00:00Z"), w_operator], 0),
              _fail("listing_withdrawn")),
        _case("REG-23", "T falls outside the listing window and inside the trust root's window for the key",
              bundle(two, 0), _fail("listing_window"), trust=trust_root(valid_until="2027-06-30T00:00:00Z"),
              t_min="2027-01-15T00:00:00Z", t_max="2027-01-15T00:00:01Z"),
        _case("REG-24", "T's uncertainty interval straddles valid_until",
              bundle([listing("gw", valid_until="2026-11-20T10:10:00Z"), tool], 0),
              _fail("listing_time_ambiguous")),
        _case("REG-25", "the listing's subject kind differs from the trust root's entry for its key",
              bundle(two, 0), _fail("listing_subject_mismatch"), trust=trust_root(gw_kind="tool")),
        _case("REG-26", "the listing names another registry's origin",
              bundle([listing("gw", registry="registry.example/other"), tool], 0, full=False),
              _fail("registry_origin_mismatch")),
        _case("REG-27", "the listing's key is not in the reviewer's trust root",
              bundle(two, 0), _fail("listing_key_not_in_trust_root"), trust=trust_root(drop="gw")),
        _case("REG-28", "the consistency proof from the pinned checkpoint does not verify",
              bundle(three, 0, consistency=[hashlib.sha256(b"y").digest()]), _fail("witness_consistency_invalid"),
              pinned=pinned_of(two)),
        _case("REG-29", "full log: a successor that moves its start before its head's has no effect; the bundle "
                        "points at it",
              bundle([gw, listing("gw", supersedes=sdigest(gw), valid_from="2026-10-15T00:00:00Z",
                                  version="1.1.0")], 1), _fail("listing_not_established")),
        _case("REG-30", "full log: an operator-signed statement of another version of the format sits in the log; "
                        "every listing's lifecycle is indeterminate",
              bundle([gw, unknown_statement(OPERATOR)], 0), _fail("registry_statement_unknown")),
        _case("REG-31", "full log: after a retired withdrawal of the head, the key lists again; the bundle points at "
                        "the new listing",
              bundle([gw, withdrawal(gw, GW, effective_from="2026-11-10T00:00:00Z"),
                      listing("gw", supersedes=sdigest(gw), valid_from="2026-11-15T00:00:00Z",
                              version="1.1.0")], 2), _fail("listing_not_established")),
        _case("REG-32", "full log: T's interval straddles the effective_from of a withdrawal",
              bundle([gw, withdrawal(gw, OPERATOR, reason="nonconformant", effective_from="2026-11-20T10:10:00Z")],
                     0), _fail("listing_time_ambiguous")),
        _case("REG-33", "full log: a copy of the listing with another unsigned keyid sits before it, then an "
                        "operator withdrawal of the listing; the copy has no effect and the listing is withdrawn",
              bundle([rekeyed(gw, _kid(TOOL)), gw, w_operator], 1), _fail("listing_withdrawn")),
        _case("REG-34", "full log: a second signature over a listing in force is the same listing; the bundle names "
                        "that copy, which established nothing",
              bundle([gw, tool, resigned(gw, GW)], 2), _fail("listing_not_established")),
        _case("REG-35", "full log: a byte-identical copy of a listing in force at a later index; the bundle names "
                        "the copy",
              bundle([gw, tool, gw], 2), _fail("listing_not_established")),
        _case("REG-36", "full log: an unknown statement signed by another established key does not block this "
                        "key's verdict",
              bundle([gw, tool, unknown_statement(TOOL)], 0), _pass("in_force")),
        _case("REG-37", "full log: an unknown statement signed by the listing's own key, after the listing",
              bundle([gw, tool, unknown_statement(GW)], 0), _fail("registry_statement_unknown")),
        _case("REG-38", "full log: a listing whose component_kind is a list, not a string, is malformed and has no "
                        "effect on the listing in force",
              bundle([gw, tool, malformed(listing("tool", version="1.1.0"), ("subject", "component_kind"),
                                          ["tool"], STRANGER)], 0), _pass("in_force")),
        _case("REG-39", "full log: an operator withdrawal whose reason is a list, not a string, is malformed and has "
                        "no effect",
              bundle([gw, tool, malformed(w_operator, ("reason",), ["nonconformant"], OPERATOR)], 0),
              _pass("in_force")),
    ]
