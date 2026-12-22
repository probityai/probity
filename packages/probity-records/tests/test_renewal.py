"""The renewal records and the offline chain and fork check: only certificates, requests and a pinned root.

Every refusal carries its own registered code, and every registered code of the check is reached by a case below."""

from __future__ import annotations

import base64
import copy
import json
import re
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from probity_records import renewal
from probity_records.core import Signer, sha256_hex
from probity_records.refusal_codes import is_registered

T0 = 1_800_000_000_000
BUILD = "sha256:" + "b" * 64
LEASE = {"epoch": 1, "leaseId": "l1", "notAfter": T0 + 60_000, "notBefore": T0, "source": "s"}


class World:
    def __init__(self) -> None:
        self.root = Signer.generate()
        self.key = Ed25519PrivateKey.generate()
        self.signed_cert = self.certificate(self.key)
        self.cert = renewal.open_certificate(self.signed_cert, [self.root.public])

    def certificate(self, key: Ed25519PrivateKey, **kw: Any) -> dict[str, Any]:
        args: dict[str, Any] = {"instance": "i1", "agent": "a", "session": "s", "build": BUILD, "model": "undeclared",
                                "not_before": T0, "not_after": T0 + 900_000, "counter": 0, "scope": "default", **kw}
        return renewal.certificate(self.root, key=renewal.raw_public(key.public_key()), **args)

    def request(self, counter: int, previous: str, at: int, **kw: Any) -> dict[str, Any]:
        args: dict[str, Any] = {"instance": "i1", "counter": counter, "previous": previous, "issued_at": at,
                                "signing_key_id": self.cert.key_id, "successor": None, "audience": self.root.key_id,
                                "epoch": 0, **kw}
        return renewal.request(_Signer(self.key), **args)

    def line(self, n: int) -> list[dict[str, Any]]:
        out, previous = [], self.cert.digest
        for counter in range(1, n + 1):
            req = self.request(counter, previous, T0 + counter * 30_000)
            out.append(req)
            previous = renewal.body_digest(req["body"])
        return out

    def verify(self, requests: list[dict[str, Any]]) -> renewal.Chain:
        return renewal.verify_chain([self.signed_cert], requests, [self.root.public])


class _Signer:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self.key = key
        self.key_id = sha256_hex(renewal.raw_public(key.public_key()))

    def sign(self, data: bytes) -> bytes:
        return self.key.sign(data)


def code_of(call: Any, *args: Any) -> str:
    with pytest.raises(renewal.RenewalError) as raised:
        call(*args)
    assert is_registered(raised.value.code)
    return str(raised.value.code)


def test_a_clean_chain_reports_its_length() -> None:
    world = World()
    chain = world.verify(world.line(5))
    assert (chain.length, chain.fork, chain.instance) == (5, None, "i1")


def test_order_and_duplicates_do_not_matter() -> None:
    world = World()
    line = world.line(4)
    assert world.verify([line[2], line[0], line[3], line[1], line[1], line[0]]).length == 4


def test_an_empty_chain_is_length_zero() -> None:
    assert World().verify([]).length == 0


def test_two_requests_on_one_previous_are_a_fork_with_both_digests() -> None:
    world = World()
    line = world.line(3)
    clone = world.request(2, renewal.body_digest(line[0]["body"]), T0 + 61_000)
    chain = world.verify([*line, clone])
    assert chain.fork is not None
    assert chain.fork.counter == 2 and chain.fork.previous == renewal.body_digest(line[0]["body"])
    assert {chain.fork.first, chain.fork.second} == {renewal.body_digest(line[1]["body"]),
                                                     renewal.body_digest(clone["body"])}


def test_a_fork_at_the_first_renewal_is_found() -> None:
    world = World()
    one, two = world.request(1, world.cert.digest, T0 + 1000), world.request(1, world.cert.digest, T0 + 2000)
    assert world.verify([one, two]).fork is not None


def test_fork_proven_needs_one_previous_and_two_different_requests() -> None:
    world = World()
    a, b = world.request(1, world.cert.digest, T0 + 1000), world.request(1, world.cert.digest, T0 + 2000)
    c = world.request(2, renewal.body_digest(a["body"]), T0 + 3000)
    certs, roots = [world.signed_cert], [world.root.public]
    assert renewal.fork_proven(a, b, certs, roots) is not None
    assert renewal.fork_proven(a, a, certs, roots) is None
    assert renewal.fork_proven(a, c, certs, roots) is None


def test_fork_proven_refuses_a_request_no_certified_key_signed() -> None:
    world = World()
    a = world.request(1, world.cert.digest, T0 + 1000)
    stranger = Ed25519PrivateKey.generate()
    b = renewal.request(_Signer(stranger), instance="i1", counter=1, previous=world.cert.digest,
                        signing_key_id=world.cert.key_id, successor=None, issued_at=T0 + 2000,
                        audience=world.root.key_id, epoch=0)
    assert code_of(renewal.fork_proven, a, b, [world.signed_cert], [world.root.public]) == "renewal_signature_unverified"


def test_a_request_outside_every_key_window_is_refused() -> None:
    world = World()
    late = world.request(1, world.cert.digest, T0 + 900_000)
    early = world.request(1, world.cert.digest, T0 - 1)
    assert code_of(world.verify, [late]) == "renewal_signature_unverified"
    assert code_of(world.verify, [early]) == "renewal_signature_unverified"


def test_a_request_for_another_instance_is_refused() -> None:
    world = World()
    other = world.request(1, world.cert.digest, T0 + 1, instance="i2")
    assert code_of(world.verify, [other]) == "renewal_instance_mismatch"


def test_a_counter_that_skips_and_a_request_that_continues_nothing_are_refused() -> None:
    world = World()
    assert code_of(world.verify, [world.request(3, world.cert.digest, T0 + 1000)]) == "renewal_counter_gap"
    assert code_of(world.verify, [world.request(1, "sha256:" + "ab" * 32, T0 + 1000)]) == "renewal_request_orphaned"


def test_a_certificate_from_an_unpinned_root_is_refused() -> None:
    world = World()
    assert code_of(renewal.open_certificate, world.signed_cert,
                   [Signer.generate().public]) == "renewal_signature_unverified"


def test_two_issuing_certificates_and_none_are_refused() -> None:
    world = World()
    roots = [world.root.public]
    assert code_of(renewal.verify_chain, [world.signed_cert, world.signed_cert], [], roots) == (
        "renewal_certificates_invalid")
    rotated = world.certificate(Ed25519PrivateKey.generate(), counter=1)
    assert code_of(renewal.verify_chain, [rotated], [], roots) == "renewal_certificates_invalid"


def test_certificates_of_one_instance_state_one_identity() -> None:
    world = World()
    rotated = world.certificate(Ed25519PrivateKey.generate(), counter=1, agent="another")
    assert code_of(renewal.verify_chain, [world.signed_cert, rotated], [],
                   [world.root.public]) == "renewal_identity_changed"
    same = world.certificate(Ed25519PrivateKey.generate(), counter=1)
    assert renewal.verify_chain([world.signed_cert, same], [], [world.root.public]).length == 0


def test_certificate_window_is_half_open() -> None:
    cert = World().cert
    assert cert.covers(cert.not_before) and cert.covers(cert.not_after - 1) and not cert.covers(cert.not_after)
    assert not cert.covers(cert.not_before - 1)


def _padded(sig: str) -> str:
    """The same 64 signature bytes in base64 whose last character carries a non-zero trailing bit."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    changed = sig[:-3] + alphabet[alphabet.index(sig[-3]) | 1] + sig[-2:]
    assert changed != sig and base64.b64decode(changed, validate=True) == base64.b64decode(sig)
    return changed


def _tampered(signed: dict[str, Any], **changes: Any) -> dict[str, Any]:
    body = {**copy.deepcopy(signed["body"]), **changes}
    return {"body": body, "sig": signed["sig"]}


def test_every_malformed_record_is_refused_with_its_own_code() -> None:
    world = World()
    req = world.request(1, world.cert.digest, T0 + 1000)
    keys = [world.key.public_key()]
    grant = renewal.grant(world.root, instance="i1", counter=1, request_digest=world.cert.digest, lease=LEASE,
                          certificate_signed=None, issued_at=T0, epoch=0)
    roots = [world.root.public]
    cases: list[tuple[str, Any, Any]] = [
        ("renewal_record_malformed", renewal.open_request, ({"body": req["body"]}, keys)),
        ("renewal_record_malformed", renewal.open_request, ({"body": 5, "sig": req["sig"]}, keys)),
        ("renewal_record_malformed", renewal.open_request, ("text", keys)),
        ("renewal_base64_invalid", renewal.open_request, ({"body": req["body"], "sig": 7}, keys)),
        ("renewal_base64_invalid", renewal.open_request, ({"body": req["body"], "sig": "not base64!"}, keys)),
        ("renewal_base64_invalid", renewal.open_request,
         ({"body": req["body"], "sig": base64.b64encode(base64.b64decode(req["sig"])).decode().rstrip("=")}, keys)),
        ("renewal_base64_invalid", renewal.open_request, ({"body": req["body"], "sig": _padded(req["sig"])}, keys)),
        ("renewal_request_members_invalid", renewal.open_request,
         ({"body": {**req["body"], "extra": 1}, "sig": req["sig"]}, keys)),
        ("renewal_request_type_invalid", renewal.open_request, (_tampered(req, type="instance-renewal/v1"), keys)),
        ("renewal_request_type_invalid", renewal.open_request, (_tampered(req, type=["instance-renewal/v2"]), keys)),
        ("renewal_request_members_invalid", renewal.check_request_body, (5,)),
        ("renewal_request_members_invalid", renewal.check_request_body,
         ({k: v for k, v in req["body"].items() if k != "type"},)),
        ("renewal_counter_invalid", renewal.open_request, (_tampered(req, counter=0), keys)),
        ("renewal_integer_invalid", renewal.open_request, (_tampered(req, counter=True), keys)),
        ("renewal_integer_invalid", renewal.open_request, (_tampered(req, counter=1.0), keys)),
        ("renewal_integer_invalid", renewal.open_request, (_tampered(req, issuedAt=-1), keys)),
        ("renewal_integer_invalid", renewal.open_request, (_tampered(req, issuedAt=2**53), keys)),
        ("renewal_digest_invalid", renewal.open_request, (_tampered(req, previous="sha256:AB"), keys)),
        ("renewal_digest_invalid", renewal.open_request, (_tampered(req, attestation="sha256:00"), keys)),
        ("renewal_text_invalid", renewal.open_request, (_tampered(req, audience=""), keys)),
        ("renewal_text_invalid", renewal.open_request, (_tampered(req, instance="i" * 513), keys)),
        ("renewal_text_invalid", renewal.open_request, (_tampered(req, keyId="café"), keys)),
        ("renewal_successor_invalid", renewal.open_request,
         (_tampered(req, successor=base64.b64encode(b"short").decode()), keys)),
        ("renewal_signature_unverified", renewal.open_request, (_tampered(req, audience="elsewhere"), keys)),
        ("renewal_signature_unverified", renewal.open_request, (req, [Ed25519PrivateKey.generate().public_key()])),
        ("renewal_signature_unverified", renewal.open_signed, (req, renewal.GRANT_DOMAIN, keys[0])),
        ("renewal_certificate_members_invalid", renewal.check_certificate_body,
         ({**world.signed_cert["body"], "extra": 1},)),
        ("renewal_certificate_type_invalid", renewal.check_certificate_body,
         (_tampered(world.signed_cert, type="x")["body"],)),
        ("renewal_text_invalid", renewal.check_certificate_body, (_tampered(world.signed_cert, agent="")["body"],)),
        ("renewal_digest_invalid", renewal.check_certificate_body,
         (_tampered(world.signed_cert, build="sha256:1")["body"],)),
        ("renewal_model_invalid", renewal.check_certificate_body, (_tampered(world.signed_cert, model="gpt")["body"],)),
        ("renewal_model_invalid", renewal.check_model, ({"id": "m", "weights": "x"},)),
        ("renewal_model_invalid", renewal.check_model, ({"digest": BUILD},)),
        ("renewal_key_invalid", renewal.check_certificate_body, (_tampered(world.signed_cert, keyId="0" * 64)["body"],)),
        ("renewal_key_invalid", renewal.check_certificate_body,
         (_tampered(world.signed_cert, key=base64.b64encode(b"x" * 31).decode())["body"],)),
        ("renewal_certificate_window_invalid", renewal.check_certificate_body,
         (_tampered(world.signed_cert, notAfter=T0)["body"],)),
        ("renewal_grant_members_invalid", renewal.check_grant_body, ({**grant["body"], "extra": 1},)),
        ("renewal_grant_type_invalid", renewal.check_grant_body, (_tampered(grant, type="x")["body"],)),
        ("renewal_grant_type_invalid", renewal.check_grant_body, (_tampered(grant, type="instance-renewal-grant/v1")["body"],)),
        ("renewal_grant_members_invalid", renewal.check_grant_body, ([],)),
        ("renewal_grant_members_invalid", renewal.check_grant_body,
         ({k: v for k, v in grant["body"].items() if k != "type"},)),
        ("renewal_certificate_members_invalid", renewal.check_certificate_body, ("text",)),
        ("renewal_certificate_members_invalid", renewal.check_certificate_body,
         ({k: v for k, v in world.signed_cert["body"].items() if k != "type"},)),
        ("renewal_lease_members_invalid", renewal.check_grant_body, (_tampered(grant, lease=5)["body"],)),
        ("renewal_lease_members_invalid", renewal.check_grant_body,
         (_tampered(grant, lease={**LEASE, "extra": 1})["body"],)),
        ("renewal_lease_window_invalid", renewal.check_grant_body,
         (_tampered(grant, lease={**LEASE, "notAfter": T0})["body"],)),
        ("renewal_signature_unverified", renewal.open_grant, (grant, [Signer.generate().public])),
        ("renewal_signature_unverified", renewal.open_grant, (_tampered(grant, counter=9), roots)),
    ]
    assert [code_of(call, *args) for _, call, args in cases] == [code for code, _, _ in cases]


def test_a_certificate_or_grant_whose_authority_names_another_key_is_refused() -> None:
    world = World()
    other = Signer.generate()
    cert = world.certificate(world.key)
    body = {**cert["body"], "authority": other.key_id}
    forged = renewal.sign(world.root, renewal.CERTIFICATE_DOMAIN, body)
    assert code_of(renewal.open_certificate, forged, [world.root.public]) == "renewal_authority_mismatch"
    grant = renewal.grant(world.root, instance="i1", counter=1, request_digest=BUILD, lease=LEASE,
                          certificate_signed=None, issued_at=T0, epoch=0)
    wrong = renewal.sign(world.root, renewal.GRANT_DOMAIN, {**grant["body"], "authority": other.key_id})
    assert code_of(renewal.open_grant, wrong, [world.root.public]) == "renewal_authority_mismatch"


def test_a_request_whose_key_id_names_another_key_is_refused() -> None:
    world = World()
    req = world.request(1, world.cert.digest, T0 + 1000, signing_key_id=world.root.key_id)
    assert code_of(renewal.open_request, req, [world.key.public_key()]) == "renewal_key_id_mismatch"


def test_the_key_id_is_a_claim_checked_against_the_verifying_key_never_a_selector() -> None:
    world = World()
    req = world.request(1, world.cert.digest, T0 + 1000)
    stranger = Ed25519PrivateKey.generate().public_key()
    shaped, used = renewal.open_request(req, [stranger, world.key.public_key()])
    assert used.public_bytes_raw() == world.key.public_key().public_bytes_raw() and shaped.counter == 1


def test_domains_do_not_cross() -> None:
    domains = (renewal.REQUEST_DOMAIN, renewal.CERTIFICATE_DOMAIN, renewal.GRANT_DOMAIN, renewal.REFUSAL_DOMAIN)
    assert len(set(domains)) == 4 and all(a == b or not a.startswith(b) for a in domains for b in domains)
    world = World()
    req = world.request(1, world.cert.digest, T0 + 1000)
    for domain in (renewal.CERTIFICATE_DOMAIN, renewal.GRANT_DOMAIN, renewal.REFUSAL_DOMAIN):
        assert code_of(renewal.open_signed, req, domain, world.key.public_key()) == "renewal_signature_unverified"


def test_grant_round_trip() -> None:
    world = World()
    grant = renewal.grant(world.root, instance="i1", counter=1, request_digest=world.cert.digest, lease=LEASE,
                          certificate_signed=None, issued_at=T0, epoch=0)
    assert renewal.open_grant(grant, [world.root.public])["lease"] == LEASE


_NAME_CASES = {"int": 1, "true": True, "none": None, "float": 1.5, "tuple": ("t",)}
_NAMES = pytest.mark.parametrize("name", list(_NAME_CASES.values()), ids=list(_NAME_CASES))
#: A tuple has no JSON form at all, so canonical JSON already refused one in a grant or certificate body before the
#: name walk (0.16.0 gives ``renewal_record_malformed`` there; a request's member checks ran first and named another
#: code). Those two cases guard the old refusal; every other name would have printed as a string.
_TUPLE_GUARD = pytest.mark.regression_guard("a tuple name has no JSON form, so 0.16.0 already refused it in this record")
_KIND_NAMES = pytest.mark.parametrize(("kind", "name"), [
    pytest.param(kind, name, id=f"{kind}-{label}",
                 marks=[_TUPLE_GUARD] if label == "tuple" and kind != "request" else [])
    for kind in ("request", "grant", "certificate") for label, name in _NAME_CASES.items()])  # fmt: skip


def _reader(world: World, kind: str) -> tuple[Any, dict[str, Any], tuple[Any, ...]]:
    """One record kind: its reader, a genuine signed record, and the reader's other arguments. Only the named kind is
    built, so a certificate case never depends on the request or grant writer."""
    roots = [world.root.public]
    if kind == "request":
        return renewal.open_request, world.request(1, world.cert.digest, T0 + 1000), ([world.key.public_key()],)
    if kind == "grant":
        return renewal.open_grant, renewal.grant(world.root, instance="i1", counter=1, request_digest=world.cert.digest,
                                                 lease=LEASE, certificate_signed=None, issued_at=T0, epoch=0), (roots,)
    return renewal.open_certificate, world.signed_cert, (roots,)


@_KIND_NAMES
def test_a_body_with_a_non_string_member_name_is_malformed(kind: str, name: Any) -> None:
    """``{1: "a"}`` would print as ``{"1": "a"}``: a reader refuses the name at any depth before any other check, and
    a writer refuses it before it signs. JSON text cannot carry such a name, so the TypeScript twin has no such input."""
    world = World()
    reader, signed, rest = _reader(world, kind)
    top = {"body": {**signed["body"], name: "a"}, "sig": signed["sig"]}
    assert code_of(reader, top, *rest) == "renewal_record_malformed"
    member = "lease" if kind == "grant" else "model" if kind == "certificate" else "instance"
    nested = {"body": {**signed["body"], member: {name: "a"}}, "sig": signed["sig"]}
    assert code_of(reader, nested, *rest) == "renewal_record_malformed"
    deep = {"body": {**signed["body"], member: [[{"x": {name: 1}}]]}, "sig": signed["sig"]}
    assert code_of(reader, deep, *rest) == "renewal_record_malformed"


@_NAMES
def test_a_writer_refuses_a_non_string_member_name_before_it_signs(name: Any) -> None:
    world = World()
    key = renewal.raw_public(world.key.public_key())
    assert code_of(lambda: world.certificate(world.key, model={"id": "m", name: "a"})) == "renewal_record_malformed"
    assert code_of(lambda: world.request(1, world.cert.digest, T0 + 1, instance={name: "a"})) == (
        "renewal_record_malformed")
    for lease in ({**LEASE, name: 1}, {**LEASE, "source": {name: 1}}):
        assert code_of(lambda bad=lease: renewal.grant(world.root, instance="i1", counter=1, request_digest=BUILD,
                                                       lease=bad, certificate_signed=None, issued_at=T0,
                                                       epoch=0)) == "renewal_record_malformed"
    nested_cert = {"body": {**world.signed_cert["body"], "key": {name: key.hex()}}, "sig": world.signed_cert["sig"]}
    assert code_of(lambda: renewal.grant(world.root, instance="i1", counter=1, request_digest=BUILD, lease=LEASE,
                                         certificate_signed=nested_cert, issued_at=T0, epoch=0)) == "renewal_record_malformed"
    assert code_of(renewal.sign, world.root, renewal.GRANT_DOMAIN, {"a": {name: 1}}) == "renewal_record_malformed"
    assert code_of(renewal.body_digest, {"a": [{name: 1}]}) == "renewal_record_malformed"


def test_a_body_too_deep_or_cyclic_is_malformed_never_a_recursion_error() -> None:
    world = World()
    req = world.request(1, world.cert.digest, T0 + 1000)
    deep: Any = "x"
    for _ in range(100_000):
        deep = {"a": deep}
    cyclic: list[Any] = []
    cyclic.append(cyclic)
    for value in (deep, cyclic):
        signed = {"body": {**req["body"], "instance": value}, "sig": req["sig"]}
        assert code_of(renewal.open_request, signed, [world.key.public_key()]) == "renewal_record_malformed"
        assert code_of(renewal.body_digest, {"a": value}) == "renewal_record_malformed"
    at_bound: Any = 1
    for _ in range(renewal._MAX_DEPTH - 1):  # the body is the first container
        at_bound = [at_bound]
    assert renewal.body_digest({"a": at_bound}).startswith("sha256:")
    assert code_of(renewal.body_digest, {"a": [at_bound]}) == "renewal_record_malformed"


# --- the format cases of the authority's runtime suite, with the codes this package reports ---------------------------

MODEL = {"id": "model-x-2026-10", "digest": "sha256:" + "d" * 64}
#: These cases move here from the runtime's own renewal suite, whose copy of the module is to be deleted. The rules they
#: check (canonical base64, the model and build members, one identity per instance) are unchanged since 0.16.0, so
#: each passes on that release: it guards the rule rather than proving this change.
_MOVED = pytest.mark.regression_guard("a format case moved from the runtime's renewal suite; its rule predates 0.17.0")


@_MOVED
def test_signature_must_be_canonical_base64() -> None:
    world = World()
    req = world.request(1, world.cert.digest, T0 + 1000)
    raw = base64.b64decode(req["sig"])
    for bad in (req["sig"] + "\n", " " + req["sig"], base64.b64encode(raw).decode().rstrip("="), "not base64!",
                _padded(req["sig"]), base64.urlsafe_b64encode(raw).decode() + "-_", 7, None):  # fmt: skip
        assert code_of(renewal.open_request, {"body": req["body"], "sig": bad}, [world.key.public_key()]) == (
            "renewal_base64_invalid")


@_MOVED
@pytest.mark.parametrize("model", ["undeclared", {"id": "m"}, MODEL])
def test_a_certificate_names_its_model(model: Any) -> None:
    world = World()
    assert renewal.check_certificate_body(world.certificate(world.key, model=model)["body"]).body["model"] == model


@_MOVED
@pytest.mark.parametrize(("model", "code"), [
    (None, "renewal_model_invalid"), ("", "renewal_model_invalid"), ("declared", "renewal_model_invalid"),
    ({}, "renewal_model_invalid"), ({"id": ""}, "renewal_text_invalid"),
    ({"id": "m", "digest": "abc"}, "renewal_digest_invalid"),
    ({"id": "m", "digest": "sha256:" + "D" * 64}, "renewal_digest_invalid"),
    ({"id": "m", "version": "1"}, "renewal_model_invalid"), ({"digest": "sha256:" + "d" * 64}, "renewal_model_invalid"),
    ({"id": "m\n"}, "renewal_text_invalid"), (["m"], "renewal_model_invalid")])  # fmt: skip
def test_a_malformed_model_is_refused(model: Any, code: str) -> None:
    world = World()
    assert code_of(lambda: world.certificate(world.key, model=model)) == code
    assert code_of(renewal.check_certificate_body, {**world.signed_cert["body"], "model": model}) == code


@_MOVED
def test_a_certificate_without_a_model_is_refused() -> None:
    body = {k: v for k, v in World().signed_cert["body"].items() if k != "model"}
    assert code_of(renewal.check_certificate_body, body) == "renewal_certificate_members_invalid"


@_MOVED
@pytest.mark.parametrize("build", ["b1", "sha256:" + "a" * 63, "sha256:" + "A" * 64, "sha512:" + "a" * 64, "",
                                   "sha256:1"])  # fmt: skip
def test_a_build_is_a_digest(build: str) -> None:
    world = World()
    assert code_of(lambda: world.certificate(world.key, build=build)) == "renewal_digest_invalid"


@_MOVED
@pytest.mark.parametrize(("member", "value"), [("session", "s-other"), ("build", "sha256:" + "c" * 64),
                                               ("model", {"id": "y"}), ("agent", "b")])  # fmt: skip
def test_the_offline_check_refuses_an_instance_whose_certificates_disagree(member: str, value: Any) -> None:
    world = World()
    successor = Ed25519PrivateKey.generate()
    window = {"not_before": T0 + 600_000, "not_after": T0 + 1_500_000, "counter": 1}
    rotated = world.certificate(successor, **window, **{member: value})
    assert code_of(renewal.verify_chain, [world.signed_cert, rotated], [], [world.root.public]) == (
        "renewal_identity_changed")
    same = world.certificate(successor, **window)
    assert renewal.verify_chain([world.signed_cert, same], [], [world.root.public]).length == 0


_REQUEST_ARGS: dict[str, Any] = {"instance": "i1", "counter": 1, "previous": BUILD, "signing_key_id": "k",
                                 "successor": None, "issued_at": T0, "audience": "aud", "epoch": 2}  # fmt: skip


def test_request_body_equals_the_signed_body() -> None:
    world = World()
    args = {**_REQUEST_ARGS, "signing_key_id": world.cert.key_id, "attestation": "sha256:" + "a" * 64}
    body = renewal.request_body(**args)
    signed = renewal.request(_Signer(world.key), **args)
    assert signed["body"] == body and renewal.open_request(signed, [world.key.public_key()])[0].body == body
    assert code_of(lambda: renewal.request_body(**{**args, "counter": 0})) == "renewal_counter_invalid"


def test_request_binding_ignores_only_the_attestation_member() -> None:
    body = renewal.request_body(**_REQUEST_ARGS)
    attested = renewal.request_body(**_REQUEST_ARGS, attestation="sha256:" + "a" * 64)
    assert renewal.request_binding(body) == renewal.request_binding(attested) == renewal.body_digest(body)
    for member, value in (("counter", 2), ("previous", "sha256:" + "c" * 64), ("signing_key_id", "k2"),
                          ("successor", b"s" * 32), ("issued_at", T0 + 1), ("audience", "aud2"), ("epoch", 3),
                          ("instance", "i2")):  # fmt: skip
        changed = renewal.request_body(**{**_REQUEST_ARGS, member: value})
        assert renewal.request_binding(changed) != renewal.request_binding(body), member
    assert code_of(renewal.request_binding, {**body, "epoch": -1}) == "renewal_integer_invalid"
    assert code_of(renewal.request_binding, {**body, "type": "instance-renewal/v1"}) == "renewal_request_type_invalid"


def test_check_name_is_the_text_rule() -> None:
    for good in ("i", "i" * 512, "agent-1 /x~"):
        assert renewal.check_name(good, "instance") == good
    for bad in ("", "i" * 513, "caf\u00e9", "a\n", "a\x00", None, 5, ["i"], b"i"):
        assert code_of(renewal.check_name, bad, "instance") == "renewal_text_invalid"


def _rotation(world: World, successor: bytes | None, *, certified: bytes | None, **cert_kw: Any) -> tuple[
        dict[str, Any], renewal.Request]:  # fmt: skip
    req = renewal.check_request_body(renewal.request_body(**{**_REQUEST_ARGS, "successor": successor,
                                                             "instance": "i1"}))  # fmt: skip
    cert = None
    if certified is not None:
        args: dict[str, Any] = {"instance": "i1", "agent": "a", "session": "s", "build": BUILD, "model": "undeclared",
                                "not_before": T0, "not_after": T0 + 900_000, "counter": 1, "scope": "default",
                                **cert_kw}  # fmt: skip
        cert = renewal.certificate(world.root, key=certified, **args)
    return renewal.grant(world.root, instance="i1", counter=1, request_digest=req.digest, lease=LEASE,
                         certificate_signed=cert, issued_at=T0, epoch=2), req


def test_a_rotation_grant_certifies_the_successor_the_request_names() -> None:
    world = World()
    successor = renewal.raw_public(Ed25519PrivateKey.generate().public_key())
    grant, req = _rotation(world, successor, certified=successor)
    body, cert = renewal.granted_successor(grant, req, [world.root.public])
    assert cert is not None and renewal.raw_public(cert.key) == successor and cert.counter == 1
    assert body == grant["body"]
    plain, plain_req = _rotation(world, None, certified=None)
    assert renewal.granted_successor(plain, plain_req, [world.root.public]) == (plain["body"], None)


def test_a_change_to_the_signed_grant_after_the_call_leaves_the_body_returned_as_signed() -> None:
    world = World()
    successor = renewal.raw_public(Ed25519PrivateKey.generate().public_key())
    made, req = _rotation(world, successor, certified=successor)
    grant = copy.deepcopy(made)  # shares no object with LEASE, so the edits below stay in this test
    signed = copy.deepcopy(grant["body"])
    opened = [renewal.granted_successor(grant, req, [world.root.public])[0],
              renewal.open_grant(grant, [world.root.public])]  # fmt: skip
    grant["body"]["lease"]["notAfter"] += 10**9
    grant["body"]["certificate"]["body"]["counter"] = 7
    assert opened == [signed, signed]


def test_a_rotation_grant_for_another_key_is_refused() -> None:
    world = World()
    asked, other = (renewal.raw_public(Ed25519PrivateKey.generate().public_key()) for _ in range(2))
    grant, req = _rotation(world, asked, certified=other)
    assert code_of(renewal.granted_successor, grant, req, [world.root.public]) == "renewal_grant_successor_mismatch"
    for cert_kw in ({"counter": 2}, {"instance": "i2"}):
        grant, req = _rotation(world, asked, certified=asked, **cert_kw)
        assert code_of(renewal.granted_successor, grant, req, [world.root.public]) == (
            "renewal_grant_successor_mismatch")


def test_a_grant_certifying_a_key_nobody_asked_for_is_refused() -> None:
    world = World()
    stranger = renewal.raw_public(Ed25519PrivateKey.generate().public_key())
    grant, req = _rotation(world, None, certified=stranger)
    assert code_of(renewal.granted_successor, grant, req, [world.root.public]) == "renewal_grant_successor_mismatch"


def test_a_rotation_grant_without_a_certificate_is_refused() -> None:
    world = World()
    asked = renewal.raw_public(Ed25519PrivateKey.generate().public_key())
    grant, req = _rotation(world, asked, certified=None)
    assert code_of(renewal.granted_successor, grant, req, [world.root.public]) == "renewal_grant_successor_mismatch"


def test_a_grant_for_another_request_is_refused() -> None:
    world = World()
    asked = renewal.raw_public(Ed25519PrivateKey.generate().public_key())
    grant, req = _rotation(world, asked, certified=asked)
    later = renewal.check_request_body({**req.body, "issuedAt": T0 + 1})
    for other in (later, renewal.check_request_body({**req.body, "instance": "i2"})):
        assert code_of(renewal.granted_successor, grant, other, [world.root.public]) == (
            "renewal_grant_successor_mismatch")
    _, plain_req = _rotation(world, None, certified=None)
    args = {"instance": "i1", "counter": 1, "request_digest": plain_req.digest, "lease": LEASE,
            "certificate_signed": None, "issued_at": T0, "epoch": 2}  # fmt: skip
    for change in ({"request_digest": BUILD}, {"instance": "i2"}, {"counter": 2}):
        signed = renewal.grant(world.root, **{**args, **change})
        assert code_of(renewal.granted_successor, signed, plain_req, [world.root.public]) == (
            "renewal_grant_successor_mismatch")


def test_a_successor_certificate_no_pinned_root_signed_is_unverified() -> None:
    world = World()
    asked = renewal.raw_public(Ed25519PrivateKey.generate().public_key())
    grant, req = _rotation(world, asked, certified=asked)
    assert code_of(renewal.granted_successor, grant, req, [Signer.generate().public]) == (
        "renewal_signature_unverified")
    assert code_of(renewal.granted_successor, {**grant, "body": {**grant["body"], "epoch": None}}, req,
                   [world.root.public]) == "renewal_integer_invalid"


def test_a_grant_is_bound_to_its_request_by_the_authority_signature() -> None:
    """The binding of a grant to its request is the authority's signed word, not the caller's earlier check: a body
    nobody signed, a body edited after signing to name this request, and a grant an unpinned key signed are refused,
    whatever certificate they carry."""
    world = World()
    plain, req = _rotation(world, None, certified=None)
    roots = [world.root.public]
    assert code_of(renewal.granted_successor, plain["body"], req, roots) == "renewal_record_malformed"
    for change in ({"requestDigest": BUILD}, {"instance": "i2"}, {"counter": 2}):
        other = renewal.grant(world.root, instance=change.get("instance", "i1"), counter=change.get("counter", 1),
                              request_digest=change.get("requestDigest", req.digest), lease=LEASE,
                              certificate_signed=None, issued_at=T0, epoch=2)  # fmt: skip
        repointed = {**other, "body": {**other["body"], "requestDigest": req.digest, "instance": "i1", "counter": 1}}
        assert code_of(renewal.granted_successor, repointed, req, roots) == "renewal_signature_unverified"
    longer = {**plain, "body": {**plain["body"], "lease": {**LEASE, "notAfter": T0 + 10**9}}}
    assert code_of(renewal.granted_successor, longer, req, roots) == "renewal_signature_unverified"
    rogue = Signer.generate()  # an unpinned key, carrying none or a genuine root-signed certificate for the key asked
    asked = renewal.raw_public(Ed25519PrivateKey.generate().public_key())
    _, rot_req = _rotation(world, asked, certified=None)
    for cert in (None, renewal.certificate(world.root, instance="i1", agent="a", session="s", build=BUILD,
                                           model="undeclared", key=asked, not_before=T0, not_after=T0 + 900_000,
                                           counter=1, scope="default")):  # fmt: skip
        forged = renewal.grant(rogue, instance="i1", counter=1, request_digest=rot_req.digest if cert else req.digest,
                               lease=LEASE, certificate_signed=cert, issued_at=T0, epoch=2)  # fmt: skip
        assert code_of(renewal.granted_successor, forged, rot_req if cert else req, roots) == (
            "renewal_signature_unverified")


#: Codes the renewal tests spell on purpose as codes no authority signs and no reader reports.
UNREGISTERED = frozenset({"renewal_shape"})


def test_every_registered_renewal_code_is_reached_by_a_case_above() -> None:
    """The registry's lifecycle.renewal codes and the cases of the renewal test files are the same set: each is
    raised in ``renewal.py`` and expected by a case, and no ``renewal_*`` code is spelled there that the registry does
    not hold, but for the ones spelled on purpose as unregistered."""
    registry = json.loads(resources.files("probity_records").joinpath("refusal_codes.json").read_text("utf-8"))
    every = {entry["code"] for entry in registry["codes"]}
    held = {entry["code"] for entry in registry["codes"] if entry["check"] == "lifecycle.renewal"}
    source = resources.files("probity_records").joinpath("renewal.py").read_text("utf-8")
    here = "".join(path.read_text("utf-8") for path in sorted(Path(__file__).parent.glob("test_renewal*.py")))
    assert held
    assert {code for code in held if f'"{code}"' not in here} == set()
    assert {code for code in held if f'"{code}"' not in source} == set()
    spelled = set(re.findall(r'"(renewal_[a-z_]+)"', here + source))
    assert spelled - every == UNREGISTERED
    assert not UNREGISTERED & every
