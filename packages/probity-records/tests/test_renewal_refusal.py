"""The renewal refusal record: the authority's signed statement that it will never accept one request, and why.

Its code is one of a closed set, ``REFUSAL_CODES``, registered under ``lifecycle.authority``. Only a code in
``DEAD_CODES`` makes the named request dead, so that the offline check sets it aside rather than counting it as a
sibling of the request its holder built in its place."""

from __future__ import annotations

import json
import math
from importlib import resources
from typing import Any

import jcs_admit
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from probity_records import renewal
from probity_records.core import Signer, key_id
from test_renewal import LEASE, T0, World, code_of

DIGEST = "sha256:" + "d" * 64
#: The code sets, written out rather than read from the module: a test that reads a name the base lacks at module
#: scope stops its whole file on the base, so the record could not judge any test in it.
DEAD = ("attestation_nonce_unknown", "clock_skew_exceeded", "renewal_epoch_stale", "rotation_pending",
        "rotation_too_early")  # fmt: skip
STOP = ("attestation_measurement_mismatch", "authority_revoked", "instance_draining", "instance_revoked",
        "renewal_fork", "renewal_replayed", "renewal_wrong_audience", "rotation_key_reused", "standing_revoked",
        "standing_unknown")  # fmt: skip


def _refusal(world: World, **kw: Any) -> dict[str, Any]:
    args: dict[str, Any] = {"instance": "i1", "request_digest": DIGEST, "code": "clock_skew_exceeded",
                            "issued_at": T0, "epoch": 0, **kw}  # fmt: skip
    return renewal.refusal(world.root, **args)


def _tampered(signed: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {"body": {**signed["body"], **changes}, "sig": signed["sig"]}


def test_a_refusal_round_trips_under_a_pinned_root() -> None:
    world = World()
    for code in renewal.REFUSAL_CODES:
        signed = _refusal(world, code=code, epoch=4)
        body = renewal.open_refusal(signed, [Signer.generate().public, world.root.public])
        assert (body["code"], body["epoch"], body["requestDigest"], body["type"]) == (
            code, 4, DIGEST, "instance-renewal-refusal/v1")


def test_every_malformed_refusal_has_its_own_code() -> None:
    world = World()
    signed = _refusal(world)
    roots = [world.root.public]
    body = signed["body"]
    cases: list[tuple[str, dict[str, Any]]] = [
        ("renewal_refusal_members_invalid", {**body, "extra": 1}),
        ("renewal_refusal_members_invalid", {k: v for k, v in body.items() if k != "epoch"}),
        ("renewal_refusal_members_invalid", {k: v for k, v in body.items() if k != "type"}),
        ("renewal_refusal_type_invalid", {**body, "type": "instance-renewal-refusal/v2"}),
        ("renewal_refusal_type_invalid", {**body, "type": "instance-renewal-refusal/v2", "extra": 1}),
        ("renewal_refusal_type_invalid", {k: v for k, v in {**body, "type": renewal.GRANT_TYPE}.items() if k != "code"}),
        ("renewal_refusal_type_invalid", {**body, "type": renewal.GRANT_TYPE}),
        ("renewal_refusal_code_invalid", {**body, "code": "renewal_shape"}),
        ("renewal_refusal_code_invalid", {**body, "code": "renewal_fork "}),
        ("renewal_refusal_code_invalid", {**body, "code": ["renewal_fork"]}),
        ("renewal_refusal_code_invalid", {**body, "code": None}),
        ("renewal_integer_invalid", {**body, "epoch": -1}),
        ("renewal_integer_invalid", {**body, "epoch": True}),
        ("renewal_integer_invalid", {**body, "issuedAt": 1.5}),
        ("renewal_integer_invalid", {**body, "issuedAt": 2**53}),
        ("renewal_text_invalid", {**body, "instance": ""}),
        ("renewal_text_invalid", {**body, "instance": "i\n"}),
        ("renewal_digest_invalid", {**body, "requestDigest": "sha256:" + "D" * 64}),
        ("renewal_digest_invalid", {**body, "requestDigest": None}),
    ]
    assert [code_of(renewal.check_refusal_body, b) for _, b in cases] == [c for c, _ in cases]
    assert [code_of(renewal.open_refusal, {"body": b, "sig": signed["sig"]}, roots) for _, b in cases] == [
        c for c, _ in cases]
    assert code_of(renewal.check_refusal_body, 5) == "renewal_refusal_members_invalid"
    assert code_of(renewal.open_refusal, {"body": body}, roots) == "renewal_record_malformed"
    assert code_of(renewal.open_refusal, {"body": body, "sig": 7}, roots) == "renewal_base64_invalid"


@pytest.mark.parametrize("signer", ["non-root", "instance-key"])
def test_a_refusal_no_pinned_root_signed_is_unverified(signer: str) -> None:
    world = World()
    other: Any = Signer.generate() if signer == "non-root" else _InstanceSigner(world.key)
    body = {**_refusal(world)["body"], "authority": other.key_id}
    forged = renewal.sign(other, renewal.REFUSAL_DOMAIN, body)
    assert code_of(renewal.open_refusal, forged, [world.root.public]) == "renewal_signature_unverified"
    assert code_of(renewal.open_refusal, _tampered(_refusal(world), epoch=1), [world.root.public]) == (
        "renewal_signature_unverified")


class _InstanceSigner:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self.key = key
        self.key_id = key_id(key.public_key())

    def sign(self, data: bytes) -> bytes:
        return self.key.sign(data)


def test_a_refusal_whose_authority_names_another_key_is_refused() -> None:
    world = World()
    body = {**_refusal(world)["body"], "authority": Signer.generate().key_id}
    signed = renewal.sign(world.root, renewal.REFUSAL_DOMAIN, body)
    assert code_of(renewal.open_refusal, signed, [world.root.public]) == "renewal_authority_mismatch"


def test_a_refusal_under_another_domain_is_unverified() -> None:
    world = World()
    body = _refusal(world)["body"]
    for domain in (renewal.GRANT_DOMAIN, renewal.REQUEST_DOMAIN, renewal.CERTIFICATE_DOMAIN):
        signed = renewal.sign(world.root, domain, body)
        assert code_of(renewal.open_refusal, signed, [world.root.public]) == "renewal_signature_unverified"


def test_the_writer_refuses_an_unregistered_code() -> None:
    world = World()
    for code in ("renewal_shape", "instance_identity_changed", "authority_unavailable", "", "CLOCK_SKEW_EXCEEDED"):
        assert code_of(lambda bad=code: _refusal(world, code=bad)) == "renewal_refusal_code_invalid"


def test_the_code_sets_partition_refusal_codes() -> None:
    assert renewal.DEAD_CODES == DEAD and renewal.STOP_CODES == STOP
    assert renewal.REFUSAL_CODES == renewal.DEAD_CODES + renewal.STOP_CODES
    assert not set(renewal.DEAD_CODES) & set(renewal.STOP_CODES)
    assert len(set(renewal.REFUSAL_CODES)) == len(renewal.REFUSAL_CODES) == 15
    assert list(renewal.DEAD_CODES) == sorted(renewal.DEAD_CODES)
    assert list(renewal.STOP_CODES) == sorted(renewal.STOP_CODES)


def test_lifecycle_authority_codes_are_exactly_refusal_codes() -> None:
    """The codes an authority may sign are identifiers inside root-signed bytes: each is registered, under its own
    check, and the registry holds no other under that check."""
    registry = json.loads(resources.files("probity_records").joinpath("refusal_codes.json").read_text("utf-8"))
    held = {entry["code"] for entry in registry["codes"] if entry["check"] == "lifecycle.authority"}
    assert held == set(renewal.REFUSAL_CODES)
    source = resources.files("probity_records").joinpath("renewal.py").read_text("utf-8")
    assert {code for code in held if f'"{code}"' not in source} == set()


#: Values with no JCS form, and the code a reader gives each when it sits in a member no other check reads first.
_NO_JCS: dict[str, Any] = {"lone-surrogate": "\ud800", "nan": math.nan, "infinity": math.inf, "past-2**53": 2**53,
                           "too-deep": None, "non-string-name": {1: "a"}}  # fmt: skip
_RECORDS = ("request", "grant", "refusal", "certificate")


def _no_jcs(name: str) -> Any:
    if name != "too-deep":
        return _NO_JCS[name]
    deep: Any = 1
    for _ in range(jcs_admit.DEFAULT_MAX_DEPTH):
        deep = [deep]
    return deep


def _signed_record(world: World, record: str) -> tuple[dict[str, Any], bytes, Any, tuple[Any, ...]]:
    """One signed record of the named kind, the domain it signs under, the reader that opens it and that reader's
    other arguments. Each test builds only its own kind, so a name the base lacks stops no other kind's case."""
    roots = [world.root.public]
    if record == "request":
        return (world.request(1, world.cert.digest, T0 + 1000), renewal.REQUEST_DOMAIN, renewal.open_request,
                ([world.key.public_key()],))  # fmt: skip
    if record == "grant":
        grant = renewal.grant(world.root, instance="i1", counter=1, request_digest=world.cert.digest, lease=LEASE,
                              certificate_signed=None, issued_at=T0, epoch=0)
        return grant, renewal.GRANT_DOMAIN, renewal.open_grant, (roots,)
    if record == "refusal":
        return _refusal(world), renewal.REFUSAL_DOMAIN, renewal.open_refusal, (roots,)
    return world.signed_cert, renewal.CERTIFICATE_DOMAIN, renewal.open_certificate, (roots,)


@pytest.mark.parametrize("value", list(_NO_JCS))
@pytest.mark.parametrize("record", _RECORDS)
def test_a_body_with_no_jcs_form_is_malformed(record: str, value: str) -> None:
    """A value JCS cannot print is a registered refusal at every reader and writer, never another exception: the
    signer and the digest refuse it as ``renewal_record_malformed``, and a reader refuses the body before its
    signature, by the walk of member names and depth or by the member check that sees it first."""
    world = World()
    signed, domain, reader, rest = _signed_record(world, record)
    hostile = {**signed["body"], "note": _no_jcs(value)}
    assert code_of(renewal.sign, world.root, domain, hostile) == "renewal_record_malformed"
    assert code_of(renewal.body_digest, hostile) == "renewal_record_malformed"
    walked = value in ("too-deep", "non-string-name")
    members = f"renewal_{record}_members_invalid"
    assert code_of(reader, {"body": hostile, "sig": signed["sig"]}, *rest) == (
        "renewal_record_malformed" if walked else members)


@pytest.mark.parametrize("value", list(_NO_JCS))
def test_a_grant_certificate_member_with_no_jcs_form_is_malformed(value: str) -> None:
    """The grant's ``certificate`` member is read as a record of its own only later, so JCS is what refuses it here."""
    world = World()
    grant = _signed_record(world, "grant")[0]
    hostile = {"body": {**grant["body"], "certificate": {"body": {"x": _no_jcs(value)}, "sig": "AA=="}},
               "sig": grant["sig"]}
    assert code_of(renewal.open_grant, hostile, [world.root.public]) == "renewal_record_malformed"


# --- dead requests in the offline check ------------------------------------------------------------------------------


def _rebuilt(world: World) -> tuple[dict[str, Any], dict[str, Any]]:
    """A request the authority refused for good, and the one its holder built in its place on the same previous."""
    return world.request(1, world.cert.digest, T0 + 1000), world.request(1, world.cert.digest, T0 + 2000)


def _naming(world: World, signed: dict[str, Any], code: str, **kw: Any) -> dict[str, Any]:
    return _refusal(world, request_digest=renewal.body_digest(signed["body"]), code=code, **kw)


@pytest.mark.parametrize("code", DEAD)
def test_a_root_signed_dead_refusal_sets_the_rebuilt_request_aside(code: str) -> None:
    world = World()
    dead, rebuilt = _rebuilt(world)
    roots = [world.root.public]
    assert renewal.verify_chain([world.signed_cert], [dead, rebuilt], roots).fork is not None
    chain = renewal.verify_chain([world.signed_cert], [dead, rebuilt], roots, [_naming(world, dead, code)])
    assert (chain.length, chain.fork, chain.last_digest) == (1, None, renewal.body_digest(rebuilt["body"]))
    assert renewal.fork_proven(dead, rebuilt, [world.signed_cert], roots, [_naming(world, dead, code)]) is None


@pytest.mark.parametrize("code", STOP)
def test_a_stop_code_refusal_does_not_set_a_request_aside(code: str) -> None:
    world = World()
    one, two = _rebuilt(world)
    roots = [world.root.public]
    refusals = [_naming(world, one, code)]
    assert renewal.verify_chain([world.signed_cert], [one, two], roots, refusals).fork is not None
    assert renewal.fork_proven(one, two, [world.signed_cert], roots, refusals) is not None


def test_a_refusal_for_another_instance_sets_nothing_aside() -> None:
    world = World()
    dead, rebuilt = _rebuilt(world)
    refusals = [_naming(world, dead, "clock_skew_exceeded", instance="i2")]
    assert renewal.verify_chain([world.signed_cert], [dead, rebuilt], [world.root.public], refusals).fork is not None


def test_a_refusal_for_another_request_leaves_the_fork() -> None:
    world = World()
    one, two = _rebuilt(world)
    elsewhere = world.request(1, world.cert.digest, T0 + 3000)
    refusals = [_naming(world, elsewhere, "clock_skew_exceeded")]
    chain = renewal.verify_chain([world.signed_cert], [one, two], [world.root.public], refusals)
    assert chain.fork is not None
    assert {chain.fork.first, chain.fork.second} == {renewal.body_digest(one["body"]), renewal.body_digest(two["body"])}


def test_a_forged_refusal_is_unverified_not_ignored() -> None:
    """A refusal no pinned root signed is a refusal of the whole check: it never counts and is never dropped."""
    world = World()
    dead, rebuilt = _rebuilt(world)
    stranger = Signer.generate()
    body = {**_naming(world, dead, "clock_skew_exceeded")["body"], "authority": stranger.key_id}
    forged = renewal.sign(stranger, renewal.REFUSAL_DOMAIN, body)
    roots = [world.root.public]
    assert code_of(renewal.verify_chain, [world.signed_cert], [dead, rebuilt], roots, [forged]) == (
        "renewal_signature_unverified")
    assert code_of(renewal.verify_chain, [world.signed_cert], [rebuilt], roots, [forged]) == (
        "renewal_signature_unverified")
    assert code_of(renewal.fork_proven, dead, rebuilt, [world.signed_cert], roots, [forged]) == (
        "renewal_signature_unverified")
    assert code_of(renewal.dead_requests, [forged], roots, "i1") == "renewal_signature_unverified"


def test_two_refusals_for_one_request_set_it_aside_once() -> None:
    world = World()
    dead, rebuilt = _rebuilt(world)
    refusals = [_naming(world, dead, "clock_skew_exceeded"), _naming(world, dead, "rotation_too_early", epoch=1)]
    assert renewal.dead_requests(refusals, [world.root.public], "i1") == {renewal.body_digest(dead["body"])}
    chain = renewal.verify_chain([world.signed_cert], [dead, rebuilt, dead], [world.root.public], refusals)
    assert (chain.length, chain.fork) == (1, None)


def test_a_dead_only_link_leaves_a_chain_of_length_zero() -> None:
    world = World()
    dead = world.request(1, world.cert.digest, T0 + 1000)
    chain = renewal.verify_chain([world.signed_cert], [dead], [world.root.public],
                                 [_naming(world, dead, "attestation_nonce_unknown")])
    assert (chain.length, chain.fork, chain.last_digest) == (0, None, world.cert.digest)


def test_a_child_of_a_dead_request_is_orphaned() -> None:
    world = World()
    dead = world.request(1, world.cert.digest, T0 + 1000)
    child = world.request(2, renewal.body_digest(dead["body"]), T0 + 2000)
    refusals = [_naming(world, dead, "renewal_epoch_stale")]
    assert code_of(renewal.verify_chain, [world.signed_cert], [dead, child], [world.root.public], refusals) == (
        "renewal_request_orphaned")


def test_fork_proven_is_none_when_either_sibling_is_dead() -> None:
    world = World()
    one, two = _rebuilt(world)
    certs, roots = [world.signed_cert], [world.root.public]
    kill_one, kill_two = _naming(world, one, "rotation_pending"), _naming(world, two, "rotation_pending")
    assert renewal.fork_proven(one, two, certs, roots, []) is not None
    assert renewal.fork_proven(one, two, certs, roots, [kill_one]) is None
    assert renewal.fork_proven(one, two, certs, roots, [kill_two]) is None
    assert renewal.fork_proven(one, two, certs, roots, [kill_one, kill_two]) is None
    assert renewal.verify_chain(certs, [one, two], roots, [kill_one, kill_two]).length == 0
