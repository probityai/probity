"""The offline check across a rotation: each request verifies only under the key current at its counter.

The key current for request n is the one certified at the greatest counter below n: the issuing key until the first
rotation, then the successor the rotation request named. A retired key never extends the chain after its successor
is certified, a successor never signs a request from before its own rotation, and a certificate at a counter whose
request on the chain named another successor (or none) is a fork: the authority certified a second line."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from probity_records import renewal
from probity_records.core import Signer
from test_renewal import BUILD, T0, _Signer, code_of


class Rotating:
    def __init__(self) -> None:
        self.root = Signer.generate()
        self.k0, self.k1 = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.c0 = self.certificate(self.k0, 0)
        self.c1 = self.certificate(self.k1, 1)
        self.start = renewal.open_certificate(self.c0, [self.root.public]).digest

    def certificate(self, key: Ed25519PrivateKey, counter: int, window: tuple[int, int] = (0, 10**15)) -> dict[str, Any]:
        return renewal.certificate(self.root, key=renewal.raw_public(key.public_key()), instance="i1", agent="a",
                                   session="s", build=BUILD, model="undeclared", not_before=window[0],
                                   not_after=window[1], counter=counter, scope="default")  # fmt: skip

    def request(self, key: Ed25519PrivateKey, counter: int, previous: str, *,
                successor: Ed25519PrivateKey | None = None, at: int | None = None) -> dict[str, Any]:  # fmt: skip
        signer = _Signer(key)
        return renewal.request(signer, instance="i1", counter=counter, previous=previous, signing_key_id=signer.key_id,
                               successor=None if successor is None else renewal.raw_public(successor.public_key()),
                               issued_at=T0 + counter * 1000 if at is None else at, audience=self.root.key_id,
                               epoch=0)  # fmt: skip

    def verify(self, certificates: list[dict[str, Any]], requests: list[dict[str, Any]]) -> renewal.Chain:
        return renewal.verify_chain(certificates, requests, [self.root.public])


def digest(signed: dict[str, Any]) -> str:
    return renewal.body_digest(signed["body"])


@pytest.mark.regression_guard("a clean rotation verified before the key was bound to its counter")
def test_a_chain_across_a_rotation_verifies_under_the_successor() -> None:
    w = Rotating()
    r1 = w.request(w.k0, 1, w.start, successor=w.k1)
    r2 = w.request(w.k1, 2, digest(r1))
    r3 = w.request(w.k1, 3, digest(r2))
    chain = w.verify([w.c0, w.c1], [r3, r1, r2])
    assert (chain.length, chain.fork, chain.last_digest) == (3, None, digest(r3))


def test_a_retired_key_cannot_renew_after_its_successor_is_certified() -> None:
    w = Rotating()
    r1 = w.request(w.k0, 1, w.start, successor=w.k1)
    r2 = w.request(w.k0, 2, digest(r1))
    assert code_of(w.verify, [w.c0, w.c1], [r1, r2]) == "renewal_signature_unverified"
    assert code_of(renewal.fork_proven, r2, w.request(w.k1, 2, digest(r1)), [w.c0, w.c1], [w.root.public]) == (
        "renewal_signature_unverified")


def test_a_successor_cannot_sign_a_request_from_before_its_rotation() -> None:
    w = Rotating()
    early = w.request(w.k1, 1, w.start)
    assert code_of(w.verify, [w.c0, w.c1], [early]) == "renewal_signature_unverified"


def test_a_key_that_asked_to_retire_cannot_renew_when_the_successor_certificate_is_withheld() -> None:
    w = Rotating()
    r1 = w.request(w.k0, 1, w.start, successor=w.k1)
    r2 = w.request(w.k0, 2, digest(r1))
    assert code_of(w.verify, [w.c0], [r1, r2]) == "renewal_signature_unverified"
    assert w.verify([w.c0], [r1]).length == 1


def test_two_certified_successors_at_one_counter_are_a_fork() -> None:
    w = Rotating()
    k2 = Ed25519PrivateKey.generate()
    c2 = w.certificate(k2, 1)
    r1 = w.request(w.k0, 1, w.start, successor=w.k1)
    r1b = w.request(w.k0, 1, w.start, successor=k2, at=T0 + 1500)
    r2 = w.request(w.k1, 2, digest(r1))
    both = w.verify([w.c0, w.c1, c2], [r1, r1b, r2])
    assert both.fork is not None and both.fork.counter == 1
    assert {both.fork.first, both.fork.second} == {digest(r1), digest(r1b)}
    hidden = w.verify([w.c0, w.c1, c2], [r1, r2])
    assert hidden.fork is not None and (hidden.fork.counter, hidden.fork.previous) == (1, w.start)
    other = renewal.open_certificate(c2, [w.root.public]).digest
    assert {hidden.fork.first, hidden.fork.second} == {digest(r1), other}


def test_a_successor_certified_at_a_counter_whose_request_rotated_nothing_is_a_fork() -> None:
    w = Rotating()
    plain = w.request(w.k0, 1, w.start)
    chain = w.verify([w.c0, w.c1], [plain])
    assert chain.fork is not None and chain.fork.counter == 1
    successor = renewal.open_certificate(w.c1, [w.root.public]).digest
    assert {chain.fork.first, chain.fork.second} == {digest(plain), successor}


def test_a_successor_certificate_given_twice_is_one_certificate() -> None:
    w = Rotating()
    r1 = w.request(w.k0, 1, w.start, successor=w.k1)
    r2 = w.request(w.k1, 2, digest(r1))
    assert w.verify([w.c0, w.c1, w.c1], [r1, r2]).length == 2


def test_one_successor_key_certified_twice_at_its_counter_verifies_in_either_order() -> None:
    w = Rotating()
    a, b = w.certificate(w.k1, 1, (0, T0 + 2500)), w.certificate(w.k1, 1, (T0 + 2500, 10**15))
    r1 = w.request(w.k0, 1, w.start, successor=w.k1)
    r2 = w.request(w.k1, 2, digest(r1))
    r3 = w.request(w.k1, 3, digest(r2))
    r4 = w.request(w.k1, 4, digest(r3))
    for certificates in ([w.c0, a, b], [w.c0, b, a]):
        chain = w.verify(certificates, [r1, r2, r3, r4])
        assert (chain.length, chain.fork) == (4, None)


def test_a_sibling_with_the_wrong_counter_is_a_counter_gap_not_a_fork() -> None:
    w = Rotating()
    r1 = w.request(w.k0, 1, w.start, successor=w.k1)
    r2 = w.request(w.k1, 2, digest(r1))
    r3 = w.request(w.k1, 3, digest(r2))
    retired = w.request(w.k0, 1, digest(r2))
    repeated = w.request(w.k1, 2, digest(r2), at=T0 + 2500)
    for stray in (retired, repeated):
        assert code_of(w.verify, [w.c0, w.c1], [r1, r2, r3, stray]) == "renewal_counter_gap"
        for pair in ((r3, stray), (stray, r3)):
            assert code_of(renewal.fork_proven, *pair, [w.c0, w.c1], [w.root.public]) == "renewal_counter_gap"
