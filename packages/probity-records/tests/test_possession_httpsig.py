"""The RFC 9421 possession signature (label ``pop``): every refusal in check order, the record it leaves, replay found
offline, and an outside RFC 9421 implementation reading the accepted rows."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from http_message_signatures import HTTPMessageVerifier, algorithms
from http_message_signatures.resolvers import MappingKeyResolver
from probity_records import httpsig
from probity_records.authority import _iat_problem
from probity_records.possession import (
    POP_TAG,
    MessageSignatureProof,
    check_message_signature,
    check_possession,
    cnf_for_jwk,
    duplicate_proofs,
    pop_record_window,
    possession_record,
    possession_record_problem,
    proof_key,
    public_jwk,
    sign_dpop,
    sign_message_signature,
)
from probity_records.server_nonce import ReplicaNonce

AT = "2026-11-23T12:00:00+00:00"
NOW = int(datetime.fromisoformat(AT).timestamp())
URL = "https://billing.example.com/mcp/refund"
BODY = b'{"jsonrpc":"2.0","method":"tools/call","id":1}'
TOKEN = "eyJhbGciOiJFZERTQSJ9.e30.c2ln"
HOLDER = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32)
OTHER = Ed25519PrivateKey.from_private_bytes(bytes([5]) * 32)
EC_HOLDER = ec.derive_private_key(0x5EED_0F_EC_4401, ec.SECP256R1())
JWK = public_jwk(HOLDER)
CNF = cnf_for_jwk(JWK)
VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "shared" / "verified_identities.json"


def signed(*, key: Any = HOLDER, method: str = "POST", url: str = URL, body: bytes | None = BODY,
           created: int = NOW - 2, ttl: int = 10, nonce: str = "pop-client-0001", authorization: str | None = None,
           **kw: Any) -> list[tuple[str, str]]:
    fields = sign_message_signature(key, method=method, target_uri=url, body=body, created=created, ttl_seconds=ttl,
                                    authorization=f"Bearer {TOKEN}" if authorization is None else authorization,
                                    nonce=nonce, **kw)
    return list(fields.items())


def check(headers: list[tuple[str, str]], *, body: bytes | None = BODY, method: str = "POST", url: str = URL,
          jwk: Any = JWK, cnf: dict[str, str] = CNF, nonce: ReplicaNonce | None = None,
          token: str | None = TOKEN) -> str:
    return check_message_signature(headers, method=method, target_uri=url, body=body, cnf=cnf, jwk=jwk, at=AT,
                                   nonce=nonce, access_token=token)[1]


def swap(headers: list[tuple[str, str]], name: str, value: str) -> list[tuple[str, str]]:
    return [(n, value if n == name else v) for n, v in headers]


def test_a_signed_request_is_accepted_and_names_its_single_use_key() -> None:
    proof, code = check_message_signature(signed(), method="POST", target_uri=URL, body=BODY, cnf=CNF, jwk=JWK, at=AT,
                                          access_token=TOKEN)
    assert code == "ok" and proof == MessageSignatureProof(CNF["jkt"], "pop-client-0001", NOW - 2, NOW + 8 + 5)
    record = possession_record(proof)
    assert record == {"binding": "httpsig-content-digest", "freshness": "clock", "iat": NOW - 2, "jkt": CNF["jkt"],
                      "jti": "pop-client-0001", "method": "httpsig"}
    assert possession_record_problem(record, CNF) is None
    assert check(signed(key=EC_HOLDER), jwk=public_jwk(EC_HOLDER), cnf=cnf_for_jwk(public_jwk(EC_HOLDER))) == "ok"


def test_a_body_swapped_by_an_intermediary_is_refused() -> None:
    assert check(signed(), body=b'{"id":2}') == "httpsig_content_mismatch"
    swapped = swap(signed(), "content-digest", httpsig.content_digest(b'{"id":2}'))
    assert check(swapped, body=b'{"id":2}') == "httpsig_signature_unverified"


def test_a_signature_for_another_target_or_method_is_unverified() -> None:
    assert check(signed(url="https://billing.example.com/mcp/payout")) == "httpsig_signature_unverified"
    assert check(signed(method="PUT")) == "httpsig_signature_unverified"
    assert check(signed(url="https://billing.example.com:8443/mcp/refund")) == "httpsig_signature_unverified"


def test_target_uri_is_the_verifiers_own() -> None:
    assert check(signed(), url="https://billing.example.com/mcp/refund\t") == "httpsig_signature_unverified"
    assert check(signed(), url="https://billing.example.com/mcp/refund#x") == "httpsig_signature_unverified"


def test_the_stamp_label_never_stands_in_for_a_possession_signature() -> None:
    from probity_records.verified_identities_vectors import stamp

    stamped = [(n.lower(), v) for n, v in stamp()]
    assert check(stamped) == "httpsig_missing"
    assert check(signed(params={"tag": "probity-principals/v1"})) == "httpsig_header_invalid"
    proof, code = check_possession(CNF, method="POST", url=URL, at=AT, access_token=TOKEN, content=BODY,
                                   signature_headers=stamped, signature_jwk=JWK)
    assert (proof, code) == (None, "dpop_proof_missing")


def test_field_names_fold_ascii_only() -> None:
    upper = [(n.upper(), v) for n, v in signed()]
    assert check(upper) == "ok"
    one = [("signature-ınput" if n == "signature-input" else n, v) for n, v in signed()]
    assert check(one) == "httpsig_malformed"
    both = [(n.replace("i", "ı", 1) if n.startswith("signature") else n, v) for n, v in signed()]
    assert check(both) == "httpsig_missing"
    assert check([(n, v) for n, v in signed() if not n.startswith("signature")]) == "httpsig_missing"


def test_repeated_fields_and_members() -> None:
    assert check([*signed(), ("Signature", "other=:AAAA:")]) == "httpsig_repeated"
    assert check([*signed(), ("authorization", "Bearer x")]) == "httpsig_repeated"
    sig = dict(signed())["signature"]
    assert check(swap(signed(), "signature", sig + ", " + sig)) == "httpsig_malformed"


def test_only_space_and_tab_are_trimmed() -> None:
    padded = swap(signed(), "authorization", f" \tBearer {TOKEN}\t ")
    assert check(padded) == "ok"
    for bad in (" ", "\x1f"):
        assert check(swap(signed(), "authorization", f"{bad}Bearer {TOKEN}")) == "httpsig_malformed"


def test_covered_list_is_exact() -> None:
    for covered in (("@method", "@target-uri", "@authority", "content-digest"),
                    ("@target-uri", "@method", "@authority", "content-digest", "authorization"),
                    ("@method", "@method", "@target-uri", "@authority", "content-digest", "authorization")):
        assert check(signed(covered=covered)) == "httpsig_header_invalid"


def test_case_and_type_of_each_parameter() -> None:
    assert check(signed(params={"alg": "ED25519"})) == "httpsig_header_invalid"
    assert check(signed(params={"tag": httpsig.sf.Token(POP_TAG)})) == "httpsig_header_invalid"
    assert check(signed(params={"created": True})) == "httpsig_header_invalid"
    assert check(signed(params={"keyid": None})) == "httpsig_header_invalid"
    sha512 = httpsig.content_digest(BODY).replace("sha-256", "SHA-256")
    assert check(swap(signed(), "content-digest", sha512)) == "httpsig_content_digest_invalid"


def test_the_algorithm_must_be_the_keys_and_the_key_the_confirmed_one() -> None:
    assert check(signed(params={"alg": "ecdsa-p256-sha256"})) == "httpsig_alg_key_mismatch"
    assert check(signed(key=OTHER)) == "httpsig_key_not_confirmed"
    assert check(signed(), jwk=None) == "httpsig_key_not_confirmed"
    assert check(signed(), jwk={**JWK, "d": "AA"}) == "httpsig_key_not_confirmed"
    assert check(signed(params={"keyid": CNF["jkt"]}, key=OTHER), jwk=public_jwk(OTHER)) == "httpsig_key_not_confirmed"


def test_the_signed_authorization_presents_the_checked_token() -> None:
    assert check(signed(authorization="Bearer another")) == "httpsig_token_mismatch"
    assert check(signed(authorization=TOKEN)) == "httpsig_token_mismatch"
    assert check(signed(authorization="Bearer another"), token=None) == "ok"


def test_time_bounds() -> None:
    assert check(signed(ttl=16)) == "httpsig_lifetime_too_long"
    assert check(signed(ttl=0)) == "httpsig_malformed"
    assert check(signed(created=NOW + 6)) == "httpsig_not_yet_valid"
    assert check(signed(created=NOW + 5)) == "ok"
    assert check(signed(created=NOW - 10, ttl=10)) == "httpsig_expired"
    assert check(signed(created=NOW - 10, ttl=11)) == "ok"


def test_nonce_lengths() -> None:
    assert check(signed(nonce="")) == "httpsig_header_invalid"
    assert check(signed(nonce="n" * 129)) == "httpsig_header_invalid"
    assert check(signed(nonce="n" * 128)) == "ok"
    replica = ReplicaNonce((bytes([0x4E]) * 32,), "gw", "gw-a-2")
    server = replica.issue(NOW - 3)
    assert check(signed(nonce=f"{server}.{'c' * 16}"), nonce=replica) == "ok"
    assert check(signed(nonce=f"{server}.{'c' * 15}"), nonce=replica) == "possession_nonce_malformed"
    assert check(signed(nonce=f"{server}.{'c' * 44}"), nonce=replica) == "possession_nonce_malformed"
    assert check(signed(nonce=f"{server}."), nonce=replica) == "possession_nonce_malformed"
    assert check(signed(nonce="pop-client-0001"), nonce=replica) == "possession_nonce_missing"
    other = ReplicaNonce((bytes([0x4E]) * 32,), "gw", "gw-b-1").issue(NOW - 3)
    assert check(signed(nonce=f"{other}.{'c' * 16}"), nonce=replica) == "possession_nonce_other_replica"
    proof, _ = check_message_signature(signed(nonce=f"{server}.{'c' * 16}"), method="POST", target_uri=URL, body=BODY,
                                       cnf=CNF, jwk=JWK, at=AT, nonce=replica)
    assert proof is not None and proof.nonce_issued == NOW - 3 and proof.replay_exp == min(NOW + 8, NOW - 3 + 15) + 5


def test_digest_is_over_the_received_content_coding() -> None:
    import gzip

    coded = gzip.compress(BODY, mtime=0)
    assert check(signed(body=BODY), body=coded) == "httpsig_content_mismatch"
    assert check(signed(body=coded), body=coded) == "ok"


def test_one_proof_form_per_request() -> None:
    dpop = sign_dpop(HOLDER, "POST", URL, iat=NOW, jti="d-1", access_token=TOKEN, content=BODY)
    got = check_possession(CNF, method="POST", url=URL, at=AT, access_token=TOKEN, dpop=dpop, content=BODY,
                           signature_headers=signed(), signature_jwk=JWK)
    assert got == (None, "possession_proof_ambiguous")
    assert check_possession(CNF, method="POST", url=URL, at=AT, access_token=TOKEN, content=BODY,
                            signature_headers=signed(), signature_jwk=JWK)[1] == "ok"
    assert check_possession(CNF, method="POST", url=URL, at=AT, access_token=TOKEN, dpop=dpop, content=BODY,
                            signature_headers=[("Signature-Input", 'sig1=("@method");created=1')])[1] == "ok"


def _authorize(n: int, record: dict[str, Any], at: str, permit: str) -> tuple[int, dict[str, Any]]:
    return n, {"predicate": {"phase": "authorize", "at": at, "permitId": permit, "authority": {"possession": record}}}


def test_a_replayed_signature_is_found_offline_by_duplicate_proofs() -> None:
    record = {"binding": "httpsig-content-digest", "freshness": "clock", "iat": NOW, "jkt": CNF["jkt"],
              "jti": "pop-client-0001", "method": "httpsig"}
    assert possession_record_problem(record, CNF) is None
    inside = datetime.fromtimestamp(NOW + 20, UTC).isoformat()
    after = datetime.fromtimestamp(NOW + 21, UTC).isoformat()
    assert duplicate_proofs([_authorize(1, record, AT, "p1"), _authorize(2, record, inside, "p2")]) == [
        (2, "httpsig_proof_replayed:1")]
    assert duplicate_proofs([_authorize(1, record, AT, "p1"), _authorize(2, record, after, "p2")]) == []
    assert duplicate_proofs([_authorize(1, record, AT, "p1"), _authorize(2, record, AT, "p1")]) == []
    assert duplicate_proofs([_authorize(1, record, 7, "p1")]) == [(1, "httpsig_proof_use_time_invalid")]  # type: ignore[arg-type]
    dpop = {**record, "method": "dpop", "binding": "dpop-content-digest"}
    assert duplicate_proofs([_authorize(1, dpop, AT, "p1"), _authorize(2, record, inside, "p2")]) == [
        (2, "httpsig_proof_replayed:1")]
    assert proof_key(CNF["jkt"], "pop-client-0001") == base64.urlsafe_b64encode(
        hashlib.sha256(f"{CNF['jkt']}.pop-client-0001".encode()).digest()).decode().rstrip("=")


def _after(seconds: int, micro: int = 0) -> str:
    return datetime.fromtimestamp(NOW + seconds, UTC).replace(microsecond=micro).isoformat()


def test_a_signature_record_is_held_to_the_window_its_online_check_admits() -> None:
    """A journal may record a pop signature from 5 s before its created to 20 s after (15 s of life, 5 s of grace for
    the write after the check), whatever skew the auditor pins for DPoP: a record no online check could have left is
    refused at the call site (the inputs of the verify read's C20 to C22, and both edges)."""
    record = {"binding": "httpsig-content-digest", "freshness": "clock", "iat": NOW, "jkt": CNF["jkt"],
              "jti": "client-nonce-0001", "method": "httpsig"}
    assert pop_record_window(NOW) == ((NOW - 5) * 1_000_000, (NOW + 20) * 1_000_000)
    for skew in (0, 120, 3600):
        for at, expect in [(_after(60), "possession_iat_outside_skew"), (_after(120), "possession_iat_outside_skew"),
                           (_after(-60), "possession_iat_outside_skew"), (_after(-6, 999_999),
                                                                          "possession_iat_outside_skew"),
                           (_after(-5), None), (AT, None), (_after(14, 999_999), None), (_after(20), None),
                           (_after(20, 1), "possession_iat_outside_skew")]:
            assert _iat_problem(record, at, skew) == expect, (at, skew)
    dpop = {**record, "method": "dpop", "binding": "dpop-content-digest"}
    assert _iat_problem(dpop, _after(60), 120) is None  # DPoP keeps the auditor's skew (C23)
    assert _iat_problem(dpop, _after(121), 120) == "possession_iat_outside_skew"


def test_a_signature_two_permits_spend_is_refused_or_found_never_neither() -> None:
    """The replay of the verify read (D1): one pop signature spent by two permits. Inside the window the replay memory
    finds it (C10, C12); outside it the call-site check refuses the later record (C11: at created + 60 the memory has
    ended, so the refusal is the window's, possession_iat_outside_skew). Swept over every half second from 10 s before
    created to 30 s after, and both edges to the microsecond: no time is admitted by the call-site check and missed by
    the memory."""
    record = {"binding": "httpsig-content-digest", "freshness": "clock", "iat": NOW, "jkt": CNF["jkt"],
              "jti": "client-nonce-0001", "method": "httpsig"}
    first = _authorize(1, record, _after(1), "p1")
    assert duplicate_proofs([first, _authorize(2, record, _after(10), "p2")]) == [(2, "httpsig_proof_replayed:1")]
    assert duplicate_proofs([first, _authorize(2, record, _after(20), "p2")]) == [(2, "httpsig_proof_replayed:1")]
    assert duplicate_proofs([first, _authorize(2, record, _after(20, 1), "p2")]) == []  # C13: and refused below
    assert _iat_problem(record, _after(20, 1), 120) == "possession_iat_outside_skew"
    assert duplicate_proofs([first, _authorize(2, record, _after(60), "p2")]) == []  # C11: the memory has ended
    assert _iat_problem(record, _after(60), 120) == "possession_iat_outside_skew"  # and the call site refuses it
    times = [_after(s // 2, 500_000 * (s % 2)) for s in range(-20, 61)]
    times += [_after(-6, 999_999), _after(-5), _after(20), _after(20, 1)]
    for at in times:
        for skew in (0, 120, 3600):
            found = duplicate_proofs([first, _authorize(2, record, at, "p2")], skew=skew)
            refused = _iat_problem(record, at, skew)
            assert found == [(2, "httpsig_proof_replayed:1")] or refused == "possession_iat_outside_skew", (at, skew)
            if refused is None:  # every time the call-site check admits, the memory covers
                assert found == [(2, "httpsig_proof_replayed:1")], (at, skew)


def test_a_signature_record_is_exactly_its_members() -> None:
    record = {"binding": "httpsig-content-digest", "freshness": "clock", "iat": NOW, "jkt": CNF["jkt"],
              "jti": "pop-client-0001", "method": "httpsig"}
    assert possession_record_problem({**record, "x5t#S256": "x"}, CNF) == "possession_record_malformed"
    assert possession_record_problem({**record, "jti": "j" * 129}, CNF) == "possession_record_malformed"
    assert possession_record_problem({**record, "jkt": "A" * 43}, CNF) == "possession_not_the_grant_key"


class _Message:
    def __init__(self, method: str, url: str, headers: dict[str, str]) -> None:
        self.method, self.url, self.headers = method, url, headers


class _NoClock(HTTPMessageVerifier):
    """The outside reader checks the signature and the base; the time bounds are this package's, read above."""

    def validate_created_and_expires(self, sig_input: Any, max_age: Any = None) -> None:
        return None


def test_the_outside_reader_verifies_every_positive_row() -> None:
    rows = [r for r in json.loads(VECTORS.read_text()) if r["id"].startswith("VH") and "refused" not in r["expected"]]
    assert {r["id"] for r in rows} == {"VH1", "VH2", "VH18"}
    for row in rows:
        jwk = row["verifier"]["holderJwk"]
        public = public_jwk_key(jwk)
        alg = algorithms.ECDSA_P256_SHA256 if jwk["kty"] == "EC" else algorithms.ED25519
        resolver = MappingKeyResolver(public_keys={row["expected"]["proof"]["jkt"]: public}, private_keys={})
        verifier = _NoClock(signature_algorithm=alg, key_resolver=resolver)
        request = row["request"]
        message = _Message(request["method"], request["url"], {n: v for n, v in request["headers"]})
        body = base64.b64decode(request["contentB64"])
        results = verifier.verify(message, max_age=None, expect_tag=POP_TAG, expect_label="pop", body=body)
        assert len(results) == 1, row["id"]
        assert dict(request["headers"])["Content-Digest"] == httpsig.content_digest(body), row["id"]


def public_jwk_key(jwk: dict[str, str]) -> Any:
    """The public key of an Ed25519 or P-256 JWK, read here with cryptography alone."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    def raw(member: str) -> bytes:
        return base64.urlsafe_b64decode(jwk[member] + "=")

    if jwk["kty"] == "EC":
        numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(raw("x"), "big"), int.from_bytes(raw("y"), "big"),
                                                ec.SECP256R1())
        return numbers.public_key()
    return Ed25519PublicKey.from_public_bytes(raw("x"))


@pytest.mark.parametrize("vid", ["VH1", "VH2", "VH18"])
def test_each_positive_row_records_an_httpsig_proof(vid: str) -> None:
    row = next(r for r in json.loads(VECTORS.read_text()) if r["id"] == vid)
    assert row["expected"]["proof"]["method"] == "httpsig"
