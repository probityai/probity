"""Renewal requests and grants are version 2: each carries the acknowledgement ``epoch``, and the type string names the
grammar, so a reader meets a record of another version as the wrong type, never as tampered members.

Version 1 (probity-records 0.13.0 to 0.16.0) had no ``epoch``. A body of one grammar is never read under the other:
the type is checked before the member set, and the two versions sign under different domain tags."""

from __future__ import annotations

import copy
import json
import math
from pathlib import Path
from typing import Any

import jcs_admit
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from probity_records import renewal
from probity_records.core import sha256_hex
from probity_records.refusal_codes import is_registered
from test_renewal import World

T0 = 1_800_000_000_000
BUILD = "sha256:" + "b" * 64
EVIDENCE = "sha256:" + "e" * 64
LEASE = {"epoch": 3, "leaseId": "l1", "notAfter": T0 + 60_000, "notBefore": T0, "source": "s"}
FIXTURE = Path(__file__).parent / "data" / "renewal_v2_records.json"
#: The version 1 grammar of probity-records 0.13.0 to 0.16.0, written here from its release so that no v1 reader is
#: kept in the package.
V1_REQUEST_TYPE, V1_GRANT_TYPE = "instance-renewal/v1", "instance-renewal-grant/v1"
V1_REQUEST_DOMAIN, V1_GRANT_DOMAIN = b"probity-instance-renewal-v1\x00", b"probity-instance-renewal-grant-v1\x00"
#: The members a version 2 request and grant carry, written out rather than read from the module.
V2_REQUEST = {"attestation", "audience", "counter", "epoch", "instance", "issuedAt", "keyId", "previous", "successor",
              "type"}  # fmt: skip
V2_GRANT = {"authority", "certificate", "counter", "epoch", "instance", "issuedAt", "lease", "requestDigest", "type"}


class _Signer:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self.key = key
        self.raw = renewal.raw_public(key.public_key())
        self.key_id = sha256_hex(self.raw)

    def sign(self, data: bytes) -> bytes:
        return self.key.sign(data)


def _seeded(first: int) -> _Signer:
    return _Signer(Ed25519PrivateKey.from_private_bytes(bytes(range(first, first + 32))))


def build_records() -> dict[str, Any]:
    """A rotation at counter 1 in epoch 3, with fixed keys: Ed25519 signs deterministically, so these are the exact
    bytes the module writes, and the fixture file holds them."""
    root, key, successor = _seeded(0), _seeded(32), _seeded(64)
    cert = renewal.certificate(root, instance="i1", agent="a", session="s", build=BUILD, model={"id": "m"},
                               key=key.raw, not_before=T0, not_after=T0 + 900_000, counter=0, scope="default")
    previous = renewal.body_digest(cert["body"])
    req = renewal.request(key, instance="i1", counter=1, previous=previous, signing_key_id=key.key_id,
                          successor=successor.raw, issued_at=T0 + 30_000, audience=root.key_id, epoch=3,
                          attestation=EVIDENCE)
    rotated = renewal.certificate(root, instance="i1", agent="a", session="s", build=BUILD, model={"id": "m"},
                                  key=successor.raw, not_before=T0 + 30_000, not_after=T0 + 930_000, counter=1,
                                  scope="default")
    grant = renewal.grant(root, instance="i1", counter=1, request_digest=renewal.body_digest(req["body"]),
                          lease=LEASE, certificate_signed=rotated, issued_at=T0 + 30_001, epoch=3)
    return {"root": renewal.b64(root.raw), "instanceKey": renewal.b64(key.raw), "certificate": cert,
            "request": req, "grant": grant}


def code_of(call: Any, *args: Any) -> str:
    with pytest.raises(renewal.RenewalError) as raised:
        call(*args)
    assert is_registered(raised.value.code)
    return str(raised.value.code)


def _public(text: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(renewal.unb64(text))


def test_the_v2_fixture_is_the_bytes_the_module_writes() -> None:
    assert json.loads(FIXTURE.read_text("utf-8")) == build_records()


def test_a_runtime_request_is_read() -> None:
    """The request the authority's runtime writes (its member set, with ``epoch``) is read by this package."""
    records = json.loads(FIXTURE.read_text("utf-8"))
    req = records["request"]
    assert set(req["body"]) == V2_REQUEST and req["body"]["type"] == "instance-renewal/v2"
    shaped, _ = renewal.open_request(req, [_public(records["instanceKey"])])
    assert (shaped.epoch, shaped.counter, shaped.attestation) == (3, 1, EVIDENCE)
    chain = renewal.verify_chain([records["certificate"]], [req], [_public(records["root"])])
    assert (chain.length, chain.fork) == (1, None)


def test_a_runtime_grant_is_read() -> None:
    records = json.loads(FIXTURE.read_text("utf-8"))
    grant = records["grant"]
    assert set(grant["body"]) == V2_GRANT and grant["body"]["type"] == "instance-renewal-grant/v2"
    body = renewal.open_grant(grant, [_public(records["root"])])
    assert (body["epoch"], body["requestDigest"]) == (3, renewal.body_digest(records["request"]["body"]))


def _v1_request(key: _Signer, previous: str) -> dict[str, Any]:
    body = {"attestation": None, "audience": "aud", "counter": 1, "instance": "i1", "issuedAt": T0 + 1, "keyId": key.key_id,
            "previous": previous, "successor": None, "type": V1_REQUEST_TYPE}  # fmt: skip
    return renewal.sign(key, V1_REQUEST_DOMAIN, body)


def _v1_grant(root: _Signer) -> dict[str, Any]:
    body = {"authority": root.key_id, "certificate": None, "counter": 1, "instance": "i1", "issuedAt": T0,
            "lease": LEASE, "requestDigest": BUILD, "type": V1_GRANT_TYPE}  # fmt: skip
    return renewal.sign(root, V1_GRANT_DOMAIN, body)


def test_a_v1_request_is_refused_by_its_type() -> None:
    """A 0.16.0 request has no ``epoch``: the reader names its type, never its members, so the refusal reads as a
    record of another version rather than as tampering."""
    key = _seeded(32)
    v1 = _v1_request(key, BUILD)
    assert code_of(renewal.check_request_body, v1["body"]) == "renewal_request_type_invalid"
    assert code_of(renewal.open_request, v1, [key.key.public_key()]) == "renewal_request_type_invalid"
    with_epoch = {**v1["body"], "epoch": 0}
    assert code_of(renewal.check_request_body, with_epoch) == "renewal_request_type_invalid"


def test_a_v1_grant_is_refused_by_its_type() -> None:
    root = _seeded(0)
    v1 = _v1_grant(root)
    assert code_of(renewal.check_grant_body, v1["body"]) == "renewal_grant_type_invalid"
    assert code_of(renewal.open_grant, v1, [root.key.public_key()]) == "renewal_grant_type_invalid"


#: Each reader, the code it gives a record of another type, and a type of another version.
_OTHER_TYPE = [("certificate", renewal.check_certificate_body, "renewal_certificate_type_invalid", "instance-certificate/v2"),
               ("request", renewal.check_request_body, "renewal_request_type_invalid", "instance-renewal/v3"),
               ("grant", renewal.check_grant_body, "renewal_grant_type_invalid", "instance-renewal-grant/v3")]  # fmt: skip


@pytest.mark.parametrize(("kind", "reader", "code", "other"), _OTHER_TYPE, ids=[k for k, *_ in _OTHER_TYPE])
def test_every_reader_names_the_type_before_the_members(kind: str, reader: Any, code: str, other: str) -> None:
    """A body of another type is refused by its type whatever members it carries, so a record of another version
    never reads as tampering."""
    body = json.loads(FIXTURE.read_text("utf-8"))[kind]["body"]
    for members in ({**body, "extra": 1}, {k: v for k, v in body.items() if k != "counter"}, body):
        for wrong in (other, None):  # JSON null is a type, the wrong one: never a missing member
            assert code_of(reader, {**members, "type": wrong}) == code


#: 0.16.0 read the members and then the type, and the certificate grammar is unchanged: a certificate whose type is null
#: was already ``renewal_certificate_type_invalid``, so that case guards the rule rather than proving this change.
_NULL_TYPE = [pytest.param("certificate", marks=pytest.mark.regression_guard(
    "0.16.0 checked the members, then the type, so a certificate whose type is null was already "
    "renewal_certificate_type_invalid; reading the type first must keep that")), "request", "grant", "refusal"]


@pytest.mark.parametrize("kind", _NULL_TYPE)
def test_a_null_type_is_the_wrong_type(kind: str) -> None:
    """``"type": null`` with every other member intact is a record of the wrong type, through the body reader and the
    signed reader alike, never a missing member. The body is signed again, so the signed reader reaches the type."""
    root, key = _seeded(0), _seeded(32)
    bodies = json.loads(FIXTURE.read_text("utf-8"))
    if kind == "refusal":
        body = renewal.refusal(root, instance="i1", request_digest=BUILD, code="clock_skew_exceeded", issued_at=T0,
                               epoch=0)["body"]
        signed = renewal.sign(root, renewal.REFUSAL_DOMAIN, {**body, "type": None})
        opener, rest = renewal.open_refusal, [root.key.public_key()]
        reader = renewal.check_refusal_body
    else:
        body = bodies[kind]["body"]
        reader = {"certificate": renewal.check_certificate_body, "request": renewal.check_request_body,
                  "grant": renewal.check_grant_body}[kind]
        domain, signer, opener, rest = {
            "certificate": (renewal.CERTIFICATE_DOMAIN, root, renewal.open_certificate, [root.key.public_key()]),
            "request": (renewal.REQUEST_DOMAIN, key, renewal.open_request, [key.key.public_key()]),
            "grant": (renewal.GRANT_DOMAIN, root, renewal.open_grant, [root.key.public_key()])}[kind]
        signed = renewal.sign(signer, domain, {**body, "type": None})
    code = f"renewal_{kind}_type_invalid"
    assert code_of(reader, signed["body"]) == code
    assert code_of(opener, signed, rest) == code


def test_a_v2_request_signed_under_the_v1_domain_is_unverified() -> None:
    records = build_records()
    key, root = _seeded(32), _seeded(0)
    req = renewal.sign(key, V1_REQUEST_DOMAIN, records["request"]["body"])
    assert code_of(renewal.open_request, req, [key.key.public_key()]) == "renewal_signature_unverified"
    grant = renewal.sign(root, V1_GRANT_DOMAIN, records["grant"]["body"])
    assert code_of(renewal.open_grant, grant, [root.key.public_key()]) == "renewal_signature_unverified"


def test_a_v1_body_signed_under_the_v2_domain_is_refused_by_its_type() -> None:
    key, root = _seeded(32), _seeded(0)
    req = renewal.sign(key, renewal.REQUEST_DOMAIN, _v1_request(key, BUILD)["body"])
    assert code_of(renewal.open_request, req, [key.key.public_key()]) == "renewal_request_type_invalid"
    grant = renewal.sign(root, renewal.GRANT_DOMAIN, _v1_grant(root)["body"])
    assert code_of(renewal.open_grant, grant, [root.key.public_key()]) == "renewal_grant_type_invalid"


def test_the_version_2_type_strings_and_domains() -> None:
    assert (renewal.REQUEST_TYPE, renewal.GRANT_TYPE) == ("instance-renewal/v2", "instance-renewal-grant/v2")
    assert (renewal.REQUEST_DOMAIN, renewal.GRANT_DOMAIN) == (b"probity-instance-renewal-v2\x00",
                                                              b"probity-instance-renewal-grant-v2\x00")
    assert (renewal.CERTIFICATE_TYPE, renewal.CERTIFICATE_DOMAIN) == ("instance-certificate/v1",
                                                                      b"probity-instance-certificate-v1\x00")


_EPOCHS = [(True, "renewal_integer_invalid"), (1.0, "renewal_integer_invalid"), (-1, "renewal_integer_invalid"),
           (2**53, "renewal_integer_invalid"), ("3", "renewal_integer_invalid"), (None, "renewal_integer_invalid")]  # fmt: skip


@pytest.mark.parametrize(("epoch", "code"), _EPOCHS, ids=["bool", "float", "negative", "2**53", "string", "null"])
def test_epoch_is_a_non_negative_integer_below_2_53(epoch: Any, code: str) -> None:
    """Every reader reads the body before any signature, so the original signature beside a changed epoch reaches
    the member check; the writers refuse the same values before they sign."""
    records = build_records()
    key, root = _seeded(32), _seeded(0)
    req = {"body": {**records["request"]["body"], "epoch": epoch}, "sig": records["request"]["sig"]}
    assert code_of(renewal.open_request, req, [key.key.public_key()]) == code
    grant = {"body": {**records["grant"]["body"], "epoch": epoch}, "sig": records["grant"]["sig"]}
    assert code_of(renewal.open_grant, grant, [root.key.public_key()]) == code
    assert code_of(lambda: renewal.request(key, instance="i1", counter=1, previous=BUILD, signing_key_id=key.key_id,
                                           successor=None, issued_at=T0, audience="aud", epoch=epoch)) == code
    assert code_of(lambda: renewal.grant(root, instance="i1", counter=1, request_digest=BUILD, lease=LEASE,
                                         certificate_signed=None, issued_at=T0, epoch=epoch)) == code


def test_epoch_at_its_bounds_is_read() -> None:
    key = _seeded(32)
    for epoch in (0, 2**53 - 1):
        req = renewal.request(key, instance="i1", counter=1, previous=BUILD, signing_key_id=key.key_id,
                              successor=None, issued_at=T0, audience="aud", epoch=epoch)
        assert renewal.open_request(req, [key.key.public_key()])[0].epoch == epoch


# --- every member of every record is read ----------------------------------------------------------------------------


class _Absent:
    def __repr__(self) -> str:
        return "ABSENT"


#: A member left out of the body, as a hostile value.
ABSENT = _Absent()
#: The values every member is tried with, one at a time: a missing member, JSON null, a boolean, a number out of
#: range, a float, and the empty text, list and object.
_HOSTILE: list[Any] = [ABSENT, None, True, -1, 2**53, 1.5, "", [], {}]
#: Each record's members and the rule that reads each one, written out from the format page and never from the module.
#: A dotted name is a member of a member. A rule that ends in "?" also admits JSON null, which the table then leaves out.
_GRAMMAR: dict[str, dict[str, str]] = {
    "certificate": {
        "agent": "text", "authority": "text", "build": "digest", "counter": "int", "instance": "text", "key": "key",
        "keyId": "key-id", "model": "model", "notAfter": "int", "notBefore": "int", "scope": "text",
        "session": "text", "type": "type", "model.id": "model-id", "model.digest": "digest"},
    "request": {
        "attestation": "digest?", "audience": "text", "counter": "int", "epoch": "int", "instance": "text",
        "issuedAt": "int", "keyId": "text", "previous": "digest", "successor": "successor?", "type": "type"},
    "grant": {
        "authority": "text", "certificate": "signed?", "counter": "int", "epoch": "int", "instance": "text",
        "issuedAt": "int", "lease": "lease", "requestDigest": "digest", "type": "type", "lease.epoch": "int",
        "lease.leaseId": "text", "lease.notAfter": "int", "lease.notBefore": "int", "lease.source": "text"},
    "refusal": {
        "authority": "text", "code": "code", "epoch": "int", "instance": "text", "issuedAt": "int",
        "requestDigest": "digest", "type": "type"},
}  # fmt: skip
#: The two codes each record's own reader gives, spelled in full.
_CODES = {
    "certificate": ("renewal_certificate_members_invalid", "renewal_certificate_type_invalid"),
    "request": ("renewal_request_members_invalid", "renewal_request_type_invalid"),
    "grant": ("renewal_grant_members_invalid", "renewal_grant_type_invalid"),
    "refusal": ("renewal_refusal_members_invalid", "renewal_refusal_type_invalid"),
}


def _with(body: dict[str, Any], path: str, value: Any) -> dict[str, Any]:
    out = copy.deepcopy(body)
    *parents, last = path.split(".")
    node = out
    for name in parents:
        node = node[name]
    if value is ABSENT:
        del node[last]
    else:
        node[last] = value
    return out


def _nested(depth: int) -> Any:
    """A value of ``depth`` nested lists."""
    out: Any = 1
    for _ in range(depth):
        out = [out]
    return out


def _expected(kind: str, path: str, rule: str, value: Any) -> str:
    """The code the format gives one member set to one hostile value."""
    members, wrong_type = _CODES[kind]
    if value is ABSENT:
        if path == "model.id":
            return "renewal_model_invalid"
        return "renewal_lease_members_invalid" if path.startswith("lease.") else members
    by_rule = {"type": wrong_type, "int": "renewal_integer_invalid", "text": "renewal_text_invalid",
               "model-id": "renewal_text_invalid", "digest": "renewal_digest_invalid", "key-id": "renewal_key_invalid",
               "model": "renewal_model_invalid", "lease": "renewal_lease_members_invalid",
               "code": "renewal_refusal_code_invalid", "signed": "renewal_record_malformed"}  # fmt: skip
    if rule == "key":
        return "renewal_key_invalid" if value == "" else "renewal_base64_invalid"
    if rule == "successor":
        return "renewal_successor_invalid" if value == "" else "renewal_base64_invalid"
    return by_rule[rule]


def _verdict(call: Any, body: Any) -> str:
    """What a reader does with a body: the registered code it refuses with, ACCEPTED, or the exception that escaped."""
    try:
        call(body)
    except renewal.RenewalError as exc:
        return str(exc.code) if is_registered(exc.code) else f"UNREGISTERED {exc.code}"
    except Exception as exc:  # noqa: BLE001 - a crash is a verdict of this table, not an error of it
        return f"CRASH {type(exc).__name__}"
    return "ACCEPTED"


def _genuine(kind: str) -> tuple[dict[str, Any], list[tuple[str, Any]]]:
    """The fixture's body of one kind, and every reader of that kind as ``(name, call on a body)``: the body reader, the
    signed reader (the original signature, so only the body decides) and the path of the offline check that reads it."""
    records = json.loads(FIXTURE.read_text("utf-8"))
    root, key = _public(records["root"]), _public(records["instanceKey"])
    if kind == "refusal":
        signed = renewal.refusal(_seeded(0), instance="i1", request_digest=renewal.body_digest(records["request"]["body"]),
                                 code="clock_skew_exceeded", issued_at=T0 + 1, epoch=3)  # fmt: skip
    else:
        signed = records[kind]
    sig = signed["sig"]
    own = {"body": None, "sig": sig}

    def opened(body: Any) -> dict[str, Any]:
        return {**own, "body": body}

    # Only the named kind's readers are reached, so a name the base lacks for another kind never hides this kind's
    # own verdict on the base (red_on_main judges each id by its own call).
    if kind == "certificate":
        return signed["body"], [
            ("check_certificate_body", renewal.check_certificate_body),
            ("open_certificate", lambda b: renewal.open_certificate(opened(b), [root])),
            ("verify_chain", lambda b: renewal.verify_chain([opened(b)], [], [root]))]
    if kind == "request":
        return signed["body"], [
            ("check_request_body", renewal.check_request_body),
            ("open_request", lambda b: renewal.open_request(opened(b), [key])),
            ("verify_chain", lambda b: renewal.verify_chain([records["certificate"]], [opened(b)], [root]))]
    if kind == "grant":
        request = renewal.check_request_body(records["request"]["body"])
        return signed["body"], [
            ("check_grant_body", renewal.check_grant_body),
            ("open_grant", lambda b: renewal.open_grant(opened(b), [root])),
            ("granted_successor", lambda b: renewal.granted_successor(opened(b), request, [root]))]
    return signed["body"], [
        ("check_refusal_body", renewal.check_refusal_body),
        ("open_refusal", lambda b: renewal.open_refusal(opened(b), [root])),
        ("dead_requests", lambda b: renewal.dead_requests([opened(b)], [root], "i1"))]


@pytest.mark.parametrize("kind", ["certificate", "request", "grant", "refusal"])
def test_every_member_of_every_record_is_read(kind: str) -> None:
    """Each member of each record, set one at a time to each hostile value, is refused with the code its rule gives,
    by every reader of the record: the body reader, the signed reader and the offline check. None is accepted and none
    escapes as another exception, and the genuine body is accepted by all of them, so no refusal is a failure of the
    set-up. ``authority`` and the grant's ``certificate`` are members like the rest: read before any signature."""
    genuine, readers = _genuine(kind)
    assert {m for m in _GRAMMAR[kind] if "." not in m} == set(genuine), "the table names every member of the record"
    wrong: list[tuple[str, str, str, str, str]] = [
        (name, "(the genuine body)", "", got, "ACCEPTED") for name, call in readers
        if (got := _verdict(call, genuine)) != "ACCEPTED"]  # fmt: skip
    rows = 0
    cases: list[tuple[str, str, Any, str]] = []
    for path, rule in _GRAMMAR[kind].items():
        bare = rule.rstrip("?")
        for value in _HOSTILE:
            if (value is None and rule.endswith("?")) or (path == "model.digest" and value is ABSENT):
                continue
            cases.append((path, repr(value), _with(genuine, path, value), _expected(kind, path, bare, value)))
    if kind == "grant":
        signed_cert, request = genuine["certificate"], json.loads(FIXTURE.read_text("utf-8"))["request"]
        for label, value, code in (
            ("text", "x", "renewal_record_malformed"), ("a signed request", request, "renewal_certificate_type_invalid"),
            ("no sig", {"body": signed_cert["body"]}, "renewal_record_malformed"),
            ("an empty body", {"body": {}, "sig": "AA=="}, "renewal_certificate_members_invalid"),
            ("sig 7", {"body": signed_cert["body"], "sig": 7}, "renewal_base64_invalid"),
            ("a null type", {**signed_cert, "body": {**signed_cert["body"], "type": None}},
             "renewal_certificate_type_invalid"),
            ("a bad authority", {**signed_cert, "body": {**signed_cert["body"], "authority": 5}},
             "renewal_text_invalid"),
            # a value with no JCS form inside the certificate member: read as a certificate, before any JCS
            ("a lone surrogate", {"body": {"x": "\ud800"}, "sig": "AA=="}, "renewal_certificate_members_invalid"),
            ("NaN", {"body": {"x": math.nan}, "sig": "AA=="}, "renewal_certificate_members_invalid"),
            ("infinity", {"body": {"x": math.inf}, "sig": "AA=="}, "renewal_certificate_members_invalid"),
            ("2**53", {"body": {"x": 2**53}, "sig": "AA=="}, "renewal_certificate_members_invalid"),
            ("too deep", {"body": {"x": _nested(jcs_admit.DEFAULT_MAX_DEPTH)}, "sig": "AA=="},
             "renewal_record_malformed"),
            ("a non-string name", {"body": {"x": {1: "a"}}, "sig": "AA=="}, "renewal_record_malformed"),
        ):  # fmt: skip
            cases.append(("certificate", label, _with(genuine, "certificate", value), code))
    for path, shown, hostile, want in cases:
        for name, call in readers:
            rows += 1
            got = _verdict(call, hostile)
            if got != want:
                wrong.append((name, path, shown, got, want))
    assert rows >= 5 * len(_GRAMMAR[kind])
    assert wrong == []


# --- the log's facts ---------------------------------------------------------------------------------------------------


def _facts(**kw: Any) -> renewal.LogFacts:
    return renewal.LogFacts(**{"epoch": 1, "newest_ms": T0 + 100_000, "skew_ms": 30_000, **kw})


def _digest(signed: dict[str, Any]) -> str:
    return renewal.body_digest(signed["body"])


def test_facts_set_aside_a_closed_epoch_request() -> None:
    world = World()
    stale = world.request(1, world.cert.digest, T0 + 200_000, epoch=0)
    rebuilt = world.request(1, world.cert.digest, T0 + 200_001, epoch=1)
    roots = [world.root.public]
    assert renewal.verify_chain([world.signed_cert], [stale, rebuilt], roots).fork is not None
    chain = renewal.verify_chain([world.signed_cert], [stale, rebuilt], roots, facts=_facts())
    assert (chain.length, chain.fork, chain.last_digest) == (1, None, _digest(rebuilt))
    assert renewal.fork_proven(stale, rebuilt, [world.signed_cert], roots, facts=_facts()) is None


def test_facts_set_aside_a_request_behind_the_log_by_more_than_the_bound() -> None:
    world = World()
    behind = world.request(1, world.cert.digest, T0 + 100_000 - 30_001, epoch=1)
    rebuilt = world.request(1, world.cert.digest, T0 + 100_000, epoch=1)
    chain = renewal.verify_chain([world.signed_cert], [behind, rebuilt], [world.root.public], facts=_facts())
    assert (chain.length, chain.fork, chain.last_digest) == (1, None, _digest(rebuilt))


def test_facts_at_the_bound_keep_the_request() -> None:
    world = World()
    at_bound = world.request(1, world.cert.digest, T0 + 100_000 - 30_000, epoch=1)
    other = world.request(1, world.cert.digest, T0 + 100_000, epoch=1)
    roots = [world.root.public]
    assert renewal.verify_chain([world.signed_cert], [at_bound, other], roots, facts=_facts()).fork is not None
    newer_epoch = world.request(1, world.cert.digest, T0 + 1, epoch=2)
    assert renewal.verify_chain([world.signed_cert], [newer_epoch, other], roots, facts=_facts()).fork is not None
    facts = _facts()
    shaped = renewal.check_request_body(at_bound["body"])
    assert not facts.dead(shaped)
    one_behind = renewal.check_request_body(world.request(1, world.cert.digest, T0 + 69_999, epoch=1)["body"])
    assert facts.dead(one_behind)


def test_facts_never_set_aside_a_judged_request() -> None:
    """The offending request of a recorded fork is judged live: facts never hide the fork the log recorded."""
    world = World()
    stale = world.request(1, world.cert.digest, T0 + 1000, epoch=0)
    other = world.request(1, world.cert.digest, T0 + 200_000, epoch=1)
    roots = [world.root.public]
    facts = _facts(judged=frozenset({_digest(stale)}))
    chain = renewal.verify_chain([world.signed_cert], [stale, other], roots, facts=facts)
    assert chain.fork is not None
    assert renewal.fork_proven(stale, other, [world.signed_cert], roots, facts=facts) is not None


def test_an_epoch_rollback_without_facts_is_kept_and_counted() -> None:
    """Signed requests alone do not prove an epoch closed: without facts a request of an earlier epoch than its
    predecessor is counted, and with facts of a later epoch it is set aside, which orphans nothing above it here."""
    world = World()
    first = world.request(1, world.cert.digest, T0 + 1000, epoch=2)
    rollback = world.request(2, _digest(first), T0 + 2000, epoch=1)
    roots = [world.root.public]
    assert renewal.verify_chain([world.signed_cert], [first, rollback], roots).length == 2
    chain = renewal.verify_chain([world.signed_cert], [first, rollback], roots, facts=_facts(epoch=2, newest_ms=0))
    assert (chain.length, chain.last_digest) == (1, _digest(first))


def test_facts_are_a_trust_input_and_forged_facts_hide_a_fork() -> None:
    """Facts set requests aside with no signature behind them, so forged facts hide a real fork: this is why a
    verifier derives facts only from the authority's log it holds, as it pins ``roots``."""
    world = World()
    one, two = world.request(1, world.cert.digest, T0 + 1000), world.request(1, world.cert.digest, T0 + 2000)
    roots = [world.root.public]
    assert renewal.verify_chain([world.signed_cert], [one, two], roots).fork is not None
    forged = renewal.LogFacts(epoch=1, newest_ms=0, skew_ms=0)
    chain = renewal.verify_chain([world.signed_cert], [one, two], roots, facts=forged)
    assert (chain.length, chain.fork) == (0, None)
    for name in ("LogFacts", "verify_chain", "fork_proven"):
        assert "authority's log" in (getattr(renewal, name).__doc__ or "")


_BAD_FACTS = [({"epoch": -1}, "renewal_integer_invalid"), ({"epoch": True}, "renewal_integer_invalid"),
              ({"newest_ms": 1.0}, "renewal_integer_invalid"), ({"newest_ms": 2**53}, "renewal_integer_invalid"),
              ({"skew_ms": "30"}, "renewal_integer_invalid"), ({"skew_ms": None}, "renewal_integer_invalid"),
              ({"judged": ["sha256:" + "a" * 64]}, "renewal_digest_invalid"),
              ({"judged": {"sha256:" + "a" * 64}}, "renewal_digest_invalid"),
              ({"judged": frozenset({"sha256:AB"})}, "renewal_digest_invalid"),
              ({"judged": frozenset({1})}, "renewal_digest_invalid")]  # fmt: skip


@pytest.mark.parametrize(("change", "code"), _BAD_FACTS)
def test_malformed_facts_are_refused(change: dict[str, Any], code: str) -> None:
    assert code_of(lambda: _facts(**change)) == code
