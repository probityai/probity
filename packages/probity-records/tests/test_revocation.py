"""The one signed revocation list: eight subject kinds, a hash chain, delta entries, root rotation.

Every reader of revocations (records audit, the TypeScript twin, the Go reader and any other) applies this format
and must agree with these refusals.
"""

from __future__ import annotations

import base64
import copy
import gc
import importlib.util
import json
import pickle
import statistics
import threading
import time
from collections.abc import MutableMapping
from datetime import timedelta
from pathlib import Path

import pytest
from probity_records import (
    REFUSAL_CODES,
    REVOCATION_KINDS,
    REVOCATION_LIST,
    Journal,
    RevocationError,
    RevocationState,
    Signer,
    Trust,
    check_subject_id,
    grant_digest,
    issue_grant,
    list_digest,
    raw_public,
    sign_approval,
    sign_revocations,
    verify_approval_live,
    verify_grant_allow,
    verify_journal,
)
from probity_records.clock import SystemClock, to_datetime
from probity_records.core import canonical, sha256_hex
from probity_records.identifiers import identifier
from probity_records.identity import jwk_thumbprint
from probity_records.possession import cnf_for_signer
from test_records import _approval, _trust, _write_run

SYSTEM_CLOCK = SystemClock()  # these cases judge windows against the host's time

PAST = "2000-01-01T00:00:00Z"
ROOT = Path(__file__).resolve().parents[1]
H = "ab" * 32
#: The RFC 7638 thumbprint of the RFC 8037 appendix A Ed25519 key, as RFC 8037 A.3 states it.
RFC8037_JWK = {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
}
THUMBPRINT = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


def _list(
    root: Signer,
    seq: int,
    entries: list,
    previous=None,
    *,
    issued_at: str = PAST,
    list_id: str = "rl",
) -> dict:
    return sign_revocations(
        root,
        list_id=list_id,
        seq=seq,
        issued_at=issued_at,
        entries=entries,
        previous=previous,
    )


def iso_now(clock: SystemClock, seconds: int = 0) -> str:
    """The clock's now plus ``seconds``, as a revocation list's UTC second."""
    return (to_datetime(clock.now()) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _entry(kind: str, ident: str, at: str = PAST, **extra) -> dict:
    return {"kind": kind, "id": ident, "revokedAt": at, **extra}


def _resign(root: Signer, body: dict) -> dict:
    """Sign an arbitrary body, bypassing the issuer's own shape check, to put a malformed list in front of a reader."""
    from probity_records.revocation import REVOCATION_DOMAIN

    try:
        message = REVOCATION_DOMAIN + canonical(body)
    except ValueError:  # a body with no canonical form: the reader must refuse its shape before any signature
        return {"body": body, "sig": base64.b64encode(bytes(64)).decode()}
    return {"body": body, "sig": base64.b64encode(root.sign(message)).decode()}


def _code(exc: pytest.ExceptionInfo[RevocationError]) -> str:
    return str(exc.value).split(":", 1)[0]


# -- the chain ---------------------------------------------------------------------------------------------------


def test_seq_rises_by_one_and_previous_is_the_digest_of_the_last_body() -> None:
    root = Signer.generate()
    first = _list(root, 1, [])
    second = _list(root, 2, [_entry("agent", "agent:a")], previous=first)
    assert second["body"]["previous"] == list_digest(first["body"])
    assert list_digest(first["body"]) == "sha256:" + sha256_hex(
        canonical(first["body"])
    )
    state = RevocationState.from_lists([second, first], {root.key_id}, list_id="rl")
    assert (state.seq, state.head, state.list_id) == (
        2,
        list_digest(second["body"]),
        "rl",
    )
    assert state.revoked("agent", "agent:a") and not state.revoked("agent", "agent:b")


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ("replay", "revocation_list_rollback"),
        ("rollback", "revocation_list_rollback"),
        ("future", "revocation_list_gap"),
        ("fork", "revocation_list_previous_mismatch"),
        ("chain", "revocation_list_other_chain"),
        ("time", "revocation_list_time_reversed"),
    ],
)
def test_out_of_order_lists_are_refused_and_leave_the_state_unchanged(
    case: str, code: str
) -> None:
    root = Signer.generate()
    one = _list(root, 1, [], issued_at="2026-06-01T00:00:00Z")
    two = _list(
        root,
        2,
        [_entry("stream", "s1")],
        previous=one,
        issued_at="2026-06-02T00:00:00Z",
    )
    state = RevocationState(roots=frozenset({root.key_id}), list_id="rl").apply(one).apply(two)
    bad = {
        "replay": two,
        "rollback": one,
        "future": _list(
            root,
            4,
            [_entry("stream", "s2")],
            previous=two,
            issued_at="2026-06-03T00:00:00Z",
        ),
        "fork": _list(
            root,
            3,
            [_entry("stream", "s2")],
            previous=one,
            issued_at="2026-06-03T00:00:00Z",
        ),
        "chain": _list(
            root,
            3,
            [_entry("stream", "s2")],
            previous=two,
            issued_at="2026-06-03T00:00:00Z",
            list_id="x",
        ),
        "time": _list(
            root,
            3,
            [_entry("stream", "s2")],
            previous=two,
            issued_at="2026-06-01T12:00:00Z",
        ),
    }[case]
    with pytest.raises(RevocationError) as exc:
        state.apply(bad)
    assert _code(exc) == code
    assert (
        state.seq == 2
        and state.revoked("stream", "s1")
        and not state.revoked("stream", "s2")
    )


def test_a_fresh_verifier_starts_at_seq_one() -> None:
    root = Signer.generate()
    one = _list(root, 1, [])
    with pytest.raises(RevocationError) as exc:
        RevocationState(roots=frozenset({root.key_id}), list_id="rl").apply(
            _list(root, 2, [], previous=one)
        )
    assert _code(exc) == "revocation_list_gap"


def test_the_list_type_is_v2_and_a_v1_list_is_refused_for_its_type() -> None:
    assert REVOCATION_LIST == identifier(
        "agent-evidence-vectors/predicate/v2/revocation-list"
    )
    root = Signer.generate()
    v1 = dict(
        _list(root, 1, [])["body"],
        type=identifier("agent-evidence-vectors/predicate/v1/revocation-list"),
    )
    with pytest.raises(RevocationError, match="^revocation_list_shape:type$"):
        RevocationState.from_lists([_resign(root, v1)], {root.key_id}, list_id="rl")


def test_lists_are_deltas_that_fold_to_the_union() -> None:
    root = Signer.generate()
    first = _list(
        root,
        1,
        [_entry("agent", "agent:a", "1999-01-01T00:00:00Z"), _entry("stream", "s1")],
    )
    second = _list(root, 2, [_entry("agent", "agent:b")], previous=first)
    state = RevocationState.from_lists([first, second], {root.key_id}, list_id="rl")
    assert state.seq == 2 and len(state.entries) == 3
    assert (
        state.revoked("agent", "agent:a")
        and state.revoked("agent", "agent:b")
        and state.revoked("stream", "s1")
    )
    assert state.revoked_at("agent", "agent:a", "1999-06-01T00:00:00Z")
    assert not state.revoked_at("agent", "agent:b", "1999-06-01T00:00:00Z")
    assert state.summary()["revoked"]["agent"] == ["agent:a", "agent:b"]


def test_a_seq_one_list_carries_entries_and_an_empty_delta_is_a_freshness_list() -> (
    None
):
    root = Signer.generate()
    first = _list(
        root, 1, [_entry("sponsor", "sponsor:acme")], issued_at="2026-06-01T00:00:00Z"
    )
    fresh = _list(root, 2, [], previous=first, issued_at="2026-06-02T00:00:00Z")
    state = RevocationState.from_lists([first, fresh], {root.key_id}, list_id="rl")
    assert (state.seq, state.issued_at, state.head) == (
        2,
        "2026-06-02T00:00:00Z",
        list_digest(fresh["body"]),
    )
    assert state.revoked("sponsor", "sponsor:acme") and len(state.entries) == 1


@pytest.mark.parametrize("edit", ["same", "retime", "reason", "add-successor"])
def test_a_list_that_names_a_subject_an_earlier_list_revoked_is_refused(
    edit: str,
) -> None:
    """An entry is published once and its revokedAt never moves: a delta cannot repeat, re-date or edit it."""
    root, other = Signer.generate(), Signer.generate()
    kept = _entry("key", other.key_id, reason="lost")
    first = _list(root, 1, [kept, _entry("sponsor", "sponsor:acme")])
    again = {
        "same": kept,
        "retime": {**kept, "revokedAt": "1999-01-01T00:00:00Z"},
        "reason": {**kept, "reason": "found"},
        "add-successor": {**kept, "successor": raw_public(root)},
    }[edit]
    state = RevocationState.from_lists([first], {root.key_id}, list_id="rl")
    with pytest.raises(RevocationError) as exc:
        state.apply(_list(root, 2, [again, _entry("stream", "s9")], previous=first))
    assert str(exc.value) == f"revocation_entry_repeated:key:{other.key_id[:12]}"
    assert state.seq == 1 and not state.revoked("stream", "s9")


def test_the_refusal_codes_are_the_delta_formats() -> None:
    assert "revocation_list_drops_entry" not in REFUSAL_CODES
    assert REFUSAL_CODES[-2:] == (
        "revocation_entry_from_future",
        "revocation_entry_repeated",
    )


# -- every state is an immutable snapshot ----------------------------------------------------------------------------


def _chain(root: Signer, *deltas: list) -> list[dict]:
    lists: list[dict] = []
    for seq, entries in enumerate(deltas, start=1):
        lists.append(_list(root, seq, entries, previous=lists[-1] if lists else None))
    return lists


def test_an_older_state_never_sees_a_later_lists_entries() -> None:
    root = Signer.generate()
    first, second, third = _chain(
        root,
        [_entry("agent", "agent:a")],
        [_entry("agent", "agent:b")],
        [_entry("agent", "agent:c")],
    )
    one = RevocationState(roots=frozenset({root.key_id}), list_id="rl").apply(first)
    two = one.apply(second)
    three = two.apply(third)
    assert sorted(one.entries) == [("agent", "agent:a")] and len(one.entries) == 1
    assert (
        not one.revoked("agent", "agent:b") and ("agent", "agent:b") not in one.entries
    )
    with pytest.raises(KeyError):
        one.entries[("agent", "agent:c")]
    assert one.summary()["revoked"]["agent"] == ["agent:a"]
    assert two.summary()["revoked"]["agent"] == ["agent:a", "agent:b"]
    assert three.summary()["revoked"]["agent"] == ["agent:a", "agent:b", "agent:c"]
    assert not isinstance(one.entries, MutableMapping)
    with pytest.raises(TypeError):
        one.entries[("agent", "agent:z")] = {}  # type: ignore[index]


def test_two_successors_of_one_state_are_both_correct() -> None:
    root = Signer.generate()
    (first,) = _chain(root, [_entry("agent", "agent:a")])
    base = RevocationState(roots=frozenset({root.key_id}), list_id="rl").apply(first)
    left = base.apply(_list(root, 2, [_entry("agent", "agent:b")], previous=first))
    right_list = _list(root, 2, [_entry("agent", "agent:c")], previous=first)
    right = base.apply(right_list)
    assert left.revoked("agent", "agent:b") and not left.revoked("agent", "agent:c")
    assert right.revoked("agent", "agent:c") and not right.revoked("agent", "agent:b")
    assert not base.revoked("agent", "agent:b") and not base.revoked("agent", "agent:c")
    # each branch goes on independently, and a key one branch adds stays out of the other
    right_next = right.apply(
        _list(root, 3, [_entry("agent", "agent:b")], previous=right_list)
    )
    assert right_next.summary()["revoked"]["agent"] == ["agent:a", "agent:b", "agent:c"]
    assert left.summary()["revoked"]["agent"] == ["agent:a", "agent:b"]
    assert right.summary()["revoked"]["agent"] == ["agent:a", "agent:c"]


def test_a_refused_list_adds_nothing_to_any_state() -> None:
    root = Signer.generate()
    (first,) = _chain(root, [_entry("agent", "agent:a")])
    base = RevocationState(roots=frozenset({root.key_id}), list_id="rl").apply(first)
    with pytest.raises(RevocationError, match="^revocation_entry_repeated:"):
        base.apply(
            _list(
                root,
                2,
                [_entry("agent", "agent:a"), _entry("agent", "agent:z")],
                previous=first,
            )
        )
    after = base.apply(_list(root, 2, [_entry("agent", "agent:y")], previous=first))
    assert not after.revoked("agent", "agent:z") and not base.revoked(
        "agent", "agent:z"
    )
    assert after.summary()["revoked"]["agent"] == ["agent:a", "agent:y"]


def test_a_state_built_with_a_plain_dict_still_applies() -> None:
    root = Signer.generate()
    first, second = _chain(
        root, [_entry("agent", "agent:a")], [_entry("agent", "agent:b")]
    )
    held = {("agent", "agent:a"): _entry("agent", "agent:a")}
    state = RevocationState(
        roots=frozenset({root.key_id}), list_id="rl", seq=1, head=list_digest(first["body"]), issued_at=PAST,
        entries=held,
    )
    after = state.apply(second)
    assert after.summary()["revoked"]["agent"] == ["agent:a", "agent:b"]
    assert sorted(state.entries) == [("agent", "agent:a")]
    held[("agent", "agent:q")] = _entry(
        "agent", "agent:q"
    )  # the caller's dict is not the state's
    with pytest.raises(
        RevocationError, match="^revocation_entry_repeated:agent:agent:a"
    ):
        state.apply(_list(root, 2, [_entry("agent", "agent:a")], previous=first))


def test_a_copied_or_pickled_state_is_a_state_of_its_own() -> None:
    root = Signer.generate()
    first, second, third = _chain(
        root,
        [_entry("agent", "agent:a")],
        [_entry("agent", "agent:b")],
        [_entry("agent", "agent:c")],
    )
    one = RevocationState(roots=frozenset({root.key_id}), list_id="rl").apply(first)
    for copied in (copy.deepcopy(one), pickle.loads(pickle.dumps(one))):
        assert copied == one and copied.summary() == one.summary()
        assert copied.apply(second).apply(third).summary()["revoked"]["agent"] == [
            "agent:a",
            "agent:b",
            "agent:c",
        ]
    assert one.summary()["revoked"]["agent"] == ["agent:a"]
    assert one.apply(second).summary()["revoked"]["agent"] == ["agent:a", "agent:b"]


def test_threads_applying_different_lists_to_one_state_each_get_their_own() -> None:
    root = Signer.generate()
    (first,) = _chain(root, [_entry("agent", "agent:a")])
    base = RevocationState(roots=frozenset({root.key_id}), list_id="rl").apply(first)
    lists = [
        _list(root, 2, [_entry("stream", f"s{i:02d}")], previous=first)
        for i in range(16)
    ]
    results: list[RevocationState | None] = [None] * len(lists)
    gate = threading.Barrier(len(lists))

    # each chain is signed ahead of time, so the threads only apply
    chains = []
    for i, lst in enumerate(lists):
        chain = [lst]
        for j in range(3, 40):
            chain.append(
                _list(
                    root, j, [_entry("stream", f"s{i:02d}-{j:02d}")], previous=chain[-1]
                )
            )
        chains.append(chain)

    def run(i: int) -> None:
        gate.wait()
        state = base
        for signed in chains[i]:
            state = state.apply(signed)
        results[i] = state

    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(lists))]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    for i, state in enumerate(results):
        assert state is not None and state.seq == 39
        want = sorted([f"s{i:02d}"] + [f"s{i:02d}-{j:02d}" for j in range(3, 40)])
        assert state.summary()["revoked"]["stream"] == want
        assert state.summary()["revoked"]["agent"] == ["agent:a"]
    assert base.summary()["revoked"]["stream"] == [] and len(base.entries) == 1


def test_a_thread_extending_the_tip_never_disturbs_readers_of_older_states() -> None:
    root = Signer.generate()
    chain = _chain(
        root,
        [_entry("agent", f"agent:{i:04d}") for i in range(200)],
        *[[_entry("stream", f"s{j:04d}")] for j in range(400)],
    )
    old = RevocationState(roots=frozenset({root.key_id}), list_id="rl").apply(chain[0])
    want = old.summary()
    done = threading.Event()
    faults: list[Exception] = []

    def read() -> None:
        try:
            while not done.is_set():
                assert old.summary() == want
                assert len(list(old.entries.items())) == 200 and len(old.entries) == 200
                assert not old.revoked("stream", "s0000")
        except (
            AssertionError,
            KeyError,
            RuntimeError,
        ) as exc:  # reported by the main thread
            faults.append(exc)

    readers = [threading.Thread(target=read) for _ in range(4)]
    for th in readers:
        th.start()
    state = old
    try:
        for signed in chain[1:]:
            state = state.apply(signed)
    finally:
        done.set()
        for th in readers:
            th.join()
    assert not faults, faults
    assert state.seq == 401 and len(state.entries) == 600


# -- cost does not grow with what is already revoked ---------------------------------------------------------------


def _delta_costs(held: int, runs: int = 21) -> tuple[float, float]:
    """Median seconds to sign, and to apply, a one-entry delta onto a state already holding ``held`` entries."""
    root = Signer.generate()
    first = _list(root, 1, [_entry("agent", f"agent:{i:07d}") for i in range(held)])
    state = RevocationState(roots=frozenset({root.key_id}), list_id="rl").apply(first)
    previous, sign, apply = first, [], []
    gc.disable()
    try:
        for n in range(runs):
            start = time.perf_counter()
            signed = _list(
                root, n + 2, [_entry("stream", f"stream:{n:03d}")], previous=previous
            )
            middle = time.perf_counter()
            state = state.apply(signed)
            sign.append(middle - start)
            apply.append(time.perf_counter() - middle)
            previous = signed
    finally:
        gc.enable()
    assert len(state.entries) == held + runs
    return statistics.median(sign), statistics.median(apply)


def test_signing_and_applying_a_delta_do_not_grow_with_the_entries_already_revoked() -> (
    None
):
    small_sign, small_apply = _delta_costs(1_000)
    large_sign, large_apply = _delta_costs(100_000)
    assert large_apply < 3 * small_apply, (small_apply, large_apply)
    assert large_sign < 3 * small_sign, (small_sign, large_sign)


# -- who may sign -------------------------------------------------------------------------------------------------


def test_a_list_from_a_key_that_is_not_a_pinned_root_is_refused() -> None:
    root, other = Signer.generate(), Signer.generate()
    with pytest.raises(RevocationError) as exc:
        RevocationState.from_lists([_list(other, 1, [])], {root.key_id}, list_id="rl")
    assert _code(exc) == "revocation_list_signer_not_a_root"


@pytest.mark.parametrize("tamper", ["entries", "sig-bytes", "sig-short", "issuer-swap"])
def test_a_forged_list_is_refused(tamper: str) -> None:
    root, other = Signer.generate(), Signer.generate()
    good = _list(root, 1, [_entry("agent", "agent:a")])
    sig = base64.b64decode(good["sig"])
    forged = {
        "entries": {**good, "body": {**good["body"], "entries": []}},
        "sig-bytes": {
            **good,
            "sig": base64.b64encode(bytes([sig[0] ^ 1]) + sig[1:]).decode(),
        },
        "sig-short": {**good, "sig": base64.b64encode(sig[:63]).decode()},
        # the presented key is a pinned root, but the signature is another key's
        "issuer-swap": {
            "body": {**good["body"], "issuerKey": raw_public(root)},
            "sig": _resign(other, {**good["body"], "issuerKey": raw_public(root)})[
                "sig"
            ],
        },
    }[tamper]
    with pytest.raises(RevocationError) as exc:
        RevocationState.from_lists([forged], {root.key_id}, list_id="rl")
    assert _code(exc) == "revocation_list_signature_unverified"


def test_root_rotation_hands_over_to_the_successor() -> None:
    old, new = Signer.generate(), Signer.generate()
    first = _list(
        old,
        1,
        [_entry("key", old.key_id, reason="rotation", successor=raw_public(new))],
    )
    second = _list(new, 2, [], previous=first)
    state = RevocationState.from_lists([first, second], {old.key_id}, list_id="rl")
    assert state.roots == frozenset({new.key_id}) and state.seq == 2
    with pytest.raises(RevocationError) as exc:
        RevocationState.from_lists(
            [first, _list(old, 2, [], previous=first)], {old.key_id},
        list_id="rl")
    assert _code(exc) == "revocation_list_signer_not_a_root"


def test_a_revoked_successor_is_never_a_root_in_either_id_order() -> None:
    other = Signer.generate()
    seen = set()
    for _ in range(64):
        old, new = Signer.generate(), Signer.generate()
        entries = [
            _entry("key", old.key_id, reason="rotation", successor=raw_public(new)),
            _entry("key", new.key_id, reason="compromised"),
        ]
        state = RevocationState.from_lists(
            [_list(old, 1, entries)], {old.key_id, other.key_id},
        list_id="rl")
        assert state.roots == frozenset({other.key_id})
        seen.add(old.key_id < new.key_id)
    assert seen == {True, False}


def test_a_successor_revoked_by_an_earlier_list_never_becomes_a_root() -> None:
    old, new, other = Signer.generate(), Signer.generate(), Signer.generate()
    first = _list(old, 1, [_entry("key", new.key_id, reason="compromised")])
    second = _list(
        old,
        2,
        [_entry("key", old.key_id, reason="rotation", successor=raw_public(new))],
        previous=first,
    )
    state = RevocationState.from_lists([first, second], {old.key_id, other.key_id}, list_id="rl")
    assert state.roots == frozenset({other.key_id})
    with pytest.raises(RevocationError) as exc:
        state.apply(_list(new, 3, [], previous=second))
    assert _code(exc) == "revocation_list_signer_not_a_root"


# -- shape --------------------------------------------------------------------------------------------------------


def _body(root: Signer, entries: list) -> dict:
    return dict(_list(root, 1, [])["body"], entries=entries)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: {**b, "extra": 1},
        lambda b: {k: v for k, v in b.items() if k != "listId"},
        lambda b: {**b, "type": "https://example.org/other-list"},
        lambda b: {**b, "seq": 0},
        lambda b: {**b, "seq": True},
        lambda b: {**b, "seq": 2**53},
        lambda b: {**b, "previous": "sha256:" + "00" * 32},
        lambda b: {**b, "issuedAt": "2026-06-01T00:00:00+00:00"},
        lambda b: {**b, "issuedAt": "2026-02-30T00:00:00Z"},
        lambda b: {**b, "issuerKey": base64.b64encode(b"\x01" * 31).decode()},
        lambda b: {**b, "listId": "has space"},
        lambda b: {**b, "entries": [_entry("tenant", "t")]},
        lambda b: {**b, "entries": [_entry("agent", "a"), _entry("agent", "a")]},
        lambda b: {**b, "entries": [_entry("stream", "s"), _entry("agent", "a")]},
        lambda b: {**b, "entries": [_entry("agent", "")]},
        lambda b: {**b, "entries": [_entry("agent", "a" * 513)]},
        lambda b: {**b, "entries": [_entry("agent", "agenté")]},
        lambda b: {**b, "entries": [_entry("grant", "AB" * 32)]},
        lambda b: {**b, "entries": [_entry("key", "ab" * 31)]},
        lambda b: {**b, "entries": [_entry("agent", "a", successor="x")]},
        lambda b: {**b, "entries": [{**_entry("agent", "a"), "note": "x"}]},
        lambda b: {**b, "entries": [_entry("agent", "a", reason=7)]},
        lambda b: {**b, "entries": [{"kind": "agent", "id": "a"}]},
    ],
)
def test_malformed_lists_are_refused_even_when_signed(mutate) -> None:
    root = Signer.generate()
    with pytest.raises(RevocationError) as exc:
        RevocationState.from_lists(
            [_resign(root, mutate(_list(root, 1, [])["body"]))], {root.key_id},
        list_id="rl")
    assert _code(exc) == "revocation_list_shape"


@pytest.mark.parametrize(
    "signed", [None, [], {"body": {}}, {"body": {}, "sig": "", "x": 1}, {"sig": ""}]
)
def test_a_list_that_is_not_an_object_of_body_and_sig_is_refused(signed) -> None:
    with pytest.raises(RevocationError) as exc:
        RevocationState(roots=frozenset({"00" * 32}), list_id="rl").apply(signed)
    assert _code(exc) == "revocation_list_shape"


def test_the_issuer_refuses_to_sign_a_malformed_list() -> None:
    root = Signer.generate()
    with pytest.raises(RevocationError) as exc:
        _list(root, 1, [_entry("tenant", "t")])
    assert _code(exc) == "revocation_list_shape"


def test_an_entry_revoked_after_the_list_was_issued_is_refused() -> None:
    root = Signer.generate()
    body = _body(root, [_entry("agent", "a", at="2026-07-01T00:00:00Z")])
    with pytest.raises(RevocationError) as exc:
        RevocationState.from_lists([_resign(root, body)], {root.key_id}, list_id="rl")
    assert _code(exc) == "revocation_entry_from_future"


def _some_id(kind: str) -> str:
    return {"grant": H, "key": H, "permit": H, "idp-key": THUMBPRINT}.get(
        kind, f"{kind}:x"
    )


def test_the_issuer_sorts_entries_and_every_kind_is_listed() -> None:
    root = Signer.generate()
    entries = [_entry(k, _some_id(k)) for k in reversed(REVOCATION_KINDS)]
    state = RevocationState.from_lists([_list(root, 1, entries)], {root.key_id}, list_id="rl")
    assert [e["kind"] for e in _list(root, 1, entries)["body"]["entries"]] == sorted(
        REVOCATION_KINDS
    )
    assert all(state.revoked(k, _some_id(k)) for k in REVOCATION_KINDS)
    assert state.revokes([("sponsor", "sponsor:x"), ("agent", "agent:none")])
    assert not state.revokes([("agent", "sponsor:x")])
    assert set(REFUSAL_CODES) >= {
        "revocation_list_shape",
        "revocation_list_rollback",
        "revocation_list_gap",
    }


def test_an_unknown_kind_in_a_query_is_a_programming_error() -> None:
    with pytest.raises(ValueError, match="unknown_revocation_kind"):
        RevocationState(roots=frozenset(), list_id="rl").revoked("tenant", "t")


# -- the records audit reads the same list ------------------------------------------------------------------------


def test_revoked_approver_approval_is_refused() -> None:
    root, approver = Signer.generate(), Signer.generate()
    signed = sign_approval(approver, _approval(approver, "00" * 32))
    pems = {"human:ops": approver.public_pem()}
    clean = RevocationState.from_lists([], {root.key_id}, list_id="rl")
    assert (
        verify_approval_live(signed, pems, clean, "2026-06-01T00:00:00Z")
        == signed["body"]
    )
    state = RevocationState.from_lists(
        [
            _list(
                root,
                1,
                [
                    _entry(
                        "key",
                        approver.key_id,
                        "2026-05-01T00:00:00Z",
                        reason="laptop lost",
                    )
                ],
                issued_at="2026-05-02T00:00:00Z",
            )
        ],
        {root.key_id},
    list_id="rl")
    assert verify_approval_live(signed, pems, state, "2026-06-01T00:00:00Z") is None
    assert (
        verify_approval_live(signed, pems, state, "2026-04-01T00:00:00Z")
        == signed["body"]
    )


def test_records_signed_after_revocation_fail_offline(tmp_path) -> None:
    root, gate, approver = Signer.generate(), Signer.generate(), Signer.generate()
    journal = Journal(tmp_path, gate, clock=SYSTEM_CLOCK)
    _write_run(journal, approver, "committed", "confirmed")
    lists = [_list(root, 1, [_entry("key", gate.key_id, reason="compromised")])]
    trust = Trust(revocations=RevocationState.from_lists(lists, {root.key_id}, list_id="rl"))
    report = verify_journal(
        tmp_path, [gate.public_pem()], journal.checkpoint(), trust=trust
    )
    assert report["verdict"] == "FAIL"
    # the three lines, and the checkpoint the same revoked key signed after its revocation
    assert [f for f in report["failures"] if "signer_key_revoked" in f] == [
        "line_1:signer_key_revoked", "line_2:signer_key_revoked", "line_3:signer_key_revoked",
        "checkpoint:signer_key_revoked",
    ]
    approver_out = Trust(
        revocations=RevocationState.from_lists(
            [_list(root, 1, [_entry("key", approver.key_id, reason="left")])],
            {root.key_id},
        list_id="rl"),
        quorum_policies=_trust(("human:ops", approver)).quorum_policies,
    )
    failures = verify_journal(
        tmp_path, [gate.public_pem()], journal.checkpoint(), trust=approver_out
    )["failures"]
    assert any("approver_key_revoked" in f for f in failures), failures
    pid = journal.statements()[0]["predicate"]["permitId"]
    permit_out = Trust(
        revocations=RevocationState.from_lists(
            [_list(root, 1, [_entry("permit", pid, reason="cancelled")])], {root.key_id},
        list_id="rl")
    )
    failures = verify_journal(
        tmp_path, [gate.public_pem()], journal.checkpoint(), trust=permit_out
    )["failures"]
    assert sum("permit_revoked" in f for f in failures) == 3
    policies = _trust(("human:ops", approver)).quorum_policies
    # a chain of no lists cannot hold a revocation in force at any line's time: nothing rests on it
    empty = Trust(revocations=RevocationState.from_lists([], {root.key_id}, list_id="rl"), quorum_policies=policies)
    stale = verify_journal(tmp_path, [gate.public_pem()], journal.checkpoint(), trust=empty)
    assert (stale["verdict"], stale["failures"], stale["revocation"]) == ("NOT_ESTABLISHED", [], "checked")
    assert stale["notEstablished"] == [
        *(f"line_{n}:revocation_not_current" for n in (1, 2, 3)), "checkpoint:revocation_not_current"
    ]
    # a freshness list issued after every line: current, nothing revoked
    fresh = _list(root, 1, [], issued_at=iso_now(SYSTEM_CLOCK, 60))
    clean = Trust(revocations=RevocationState.from_lists([fresh], {root.key_id}, list_id="rl"), quorum_policies=policies)
    report = verify_journal(tmp_path, [gate.public_pem()], journal.checkpoint(), trust=clean)
    assert (report["verdict"], report["revocationHead"]["seq"]) == ("PASS", 1), report["failures"]


def test_revoking_a_parent_grant_revokes_its_descendants() -> None:
    root, agent, sub, rev = (Signer.generate() for _ in range(4))
    tools = {"t": {"args": {"n": {"type": "range", "max": 10}}}}
    parent = issue_grant(
        root,
        grant_id="p",
        holder_key=raw_public(agent),
        cnf=cnf_for_signer(agent),
        tools=tools,
        max_depth=1,
        not_before="2026-01-01T00:00:00Z",
        expires_at="2099-01-01T00:00:00Z",
    )
    child = issue_grant(
        agent,
        grant_id="c",
        holder_key=raw_public(sub),
        cnf=cnf_for_signer(sub),
        tools=tools,
        parent=parent,
        not_before="2026-01-01T00:00:00Z",
        expires_at="2099-01-01T00:00:00Z",
    )
    state = RevocationState.from_lists(
        [_list(rev, 1, [_entry("grant", grant_digest(parent["body"]))])], {rev.key_id},
    list_id="rl")
    verdict = verify_grant_allow(
        [parent, child],
        "t",
        {"n": 1},
        "2026-06-01T00:00:00Z",
        {root.key_id},
        set(state.revoked_grants()),
        state.key_revoked,
    )
    assert verdict["reason"] == "grant_revoked:0"
    key_state = RevocationState.from_lists(
        [_list(rev, 1, [_entry("key", agent.key_id)])], {rev.key_id},
    list_id="rl")
    verdict = verify_grant_allow(
        [parent, child],
        "t",
        {"n": 1},
        "2026-06-01T00:00:00Z",
        {root.key_id},
        set(),
        key_state.key_revoked,
    )
    assert verdict["reason"] == "grant_issuer_key_revoked:1"


def test_state_carries_the_newest_lists_signed_issue_time() -> None:
    root = Signer.generate()
    first = _list(root, 1, [], issued_at="2026-06-01T00:00:00Z", list_id="L")
    second = _list(
        root, 2, [], previous=first, issued_at="2026-06-02T00:00:00Z", list_id="L"
    )
    assert (
        RevocationState.from_lists([first, second], {root.key_id}, list_id="rl").issued_at
        == "2026-06-02T00:00:00Z"
    )


# -- the shared vectors every other reader runs -------------------------------------------------------------------


def _generator():
    spec = importlib.util.spec_from_file_location(
        "gen_shared_vectors", ROOT / "scripts" / "gen_shared_vectors.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_shared_revocation_vectors_are_this_packages_output() -> None:
    rows = _generator().revocation_rows()
    assert rows == json.loads(
        (ROOT / "vectors" / "shared" / "revocation.json").read_text()
    )
    codes = {row["expected"]["refused"] for row in rows if "refused" in row["expected"]}
    assert codes == set(REFUSAL_CODES), set(REFUSAL_CODES) - codes


def test_every_shared_vector_holds_under_this_reader() -> None:
    for row in json.loads(
        (ROOT / "vectors" / "shared" / "revocation.json").read_text()
    ):
        state = RevocationState(roots=frozenset(row["roots"]), list_id=row["listId"])
        expected = row["expected"]
        for index, signed in enumerate(row["lists"]):
            try:
                state = state.apply(signed)
            except RevocationError as exc:
                assert expected.get("refused") == str(exc).split(":", 1)[0], row["id"]
                assert expected.get("index") == index, row["id"]
                break
        else:
            assert expected.get("state") == state.summary(), row["id"]


@pytest.mark.parametrize(
    ("kind", "ident"),
    [
        ("grant", "a" * 64),
        ("key", "0" * 64),
        ("permit", "f" * 64),
        ("agent", "agent://tenant/a"),
        ("stream", "s"),
        ("sponsor", "issuer#subject"),
        ("build", "x" * 512),
    ],
)
def test_check_subject_id_admits_every_id_a_list_can_name(
    kind: str, ident: str
) -> None:
    check_subject_id(kind, ident)


@pytest.mark.parametrize(
    ("kind", "ident", "why"),
    [
        ("grant", "A" * 64, "entry_id_form:grant"),
        ("key", "a" * 63, "entry_id_form:key"),
        ("agent", "", "entry_id_form:agent"),
        ("agent", "caf\u00e9", "entry_id_form:agent"),
        ("stream", "x" * 513, "entry_id_form:stream"),
        ("sponsor", 7, "entry_id_form:sponsor"),
        ("user", "u", "entry_kind_unknown"),
    ],
)
def test_check_subject_id_refuses_what_no_list_can_name(
    kind: str, ident: object, why: str
) -> None:
    with pytest.raises(RevocationError, match=f"^revocation_list_shape:{why}$"):
        check_subject_id(kind, ident)


# -- identity provider signing keys (kind "idp-key", named by RFC 7638 thumbprint) ---------------------------------


def _loosen(char: str) -> str:
    """The same base64url digit with its lowest bit set: unused in a thumbprint's last digit, so a second spelling."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return alphabet[alphabet.index(char) | 1]


#: Each id an idp-key entry must refuse, with what is wrong with it.
BAD_THUMBPRINTS = {
    "42 characters": THUMBPRINT[:-1],
    "44 characters": THUMBPRINT + "A",
    "padded": THUMBPRINT + "=",
    "padding inside 43 characters": THUMBPRINT[:-1] + "=",
    "a padding character among the digits": THUMBPRINT[:20] + "=" + THUMBPRINT[21:],
    "a 64-hex key id": "ab" * 32,
    "the standard base64 alphabet": THUMBPRINT.replace("_", "/"),
    "nonzero unused bits in the last digit": THUMBPRINT[:-1] + _loosen(THUMBPRINT[-1]),
    "empty": "",
}


def test_the_thumbprint_constant_is_rfc8037s() -> None:
    assert jwk_thumbprint(RFC8037_JWK) == THUMBPRINT


def test_an_idp_key_entry_is_read_by_its_thumbprint() -> None:
    root = Signer.generate()
    state = RevocationState.from_lists(
        [
            _list(
                root,
                1,
                [
                    _entry(
                        "idp-key",
                        THUMBPRINT,
                        "2026-05-01T00:00:00Z",
                        reason="signing key leaked",
                    )
                ],
                issued_at="2026-05-02T00:00:00Z",
            )
        ],
        {root.key_id},
    list_id="rl")
    assert state.revoked("idp-key", THUMBPRINT) and state.revoked_ids(
        "idp-key"
    ) == frozenset({THUMBPRINT})
    assert not state.revoked("key", THUMBPRINT)
    assert state.summary()["revoked"]["idp-key"] == [THUMBPRINT]
    check_subject_id("idp-key", THUMBPRINT)


def test_idp_key_revoked_holds_at_and_after_revoked_at_only() -> None:
    root = Signer.generate()
    state = RevocationState.from_lists(
        [
            _list(
                root,
                1,
                [_entry("idp-key", THUMBPRINT, "2026-05-01T00:00:00Z")],
                issued_at="2026-05-02T00:00:00Z",
            )
        ],
        {root.key_id},
    list_id="rl")
    assert not state.idp_key_revoked(THUMBPRINT, "2026-04-30T23:59:59Z")
    assert state.idp_key_revoked(THUMBPRINT, "2026-05-01T00:00:00Z")
    assert state.idp_key_revoked(THUMBPRINT, "2026-05-01T01:00:00+01:00")
    assert state.idp_key_revoked(THUMBPRINT, "2026-06-01T00:00:00Z")
    assert not state.idp_key_revoked(THUMBPRINT[:-1] + "A", "2026-06-01T00:00:00Z")
    assert not state.key_revoked(THUMBPRINT, "2026-06-01T00:00:00Z")


@pytest.mark.parametrize(
    "ident", list(BAD_THUMBPRINTS.values()), ids=list(BAD_THUMBPRINTS)
)
def test_an_idp_key_id_that_is_not_one_thumbprint_spelling_is_refused(
    ident: str,
) -> None:
    with pytest.raises(
        RevocationError, match="^revocation_list_shape:entry_id_form:idp-key$"
    ):
        check_subject_id("idp-key", ident)
    root = Signer.generate()
    with pytest.raises(
        RevocationError, match="^revocation_list_shape:entry_id_form:idp-key$"
    ):
        RevocationState.from_lists(
            [_resign(root, _body(root, [_entry("idp-key", ident)]))], {root.key_id},
        list_id="rl")


def test_a_thumbprint_never_names_a_key_entry() -> None:
    with pytest.raises(
        RevocationError, match="^revocation_list_shape:entry_id_form:key$"
    ):
        check_subject_id("key", THUMBPRINT)


def test_an_idp_key_entry_carries_no_successor() -> None:
    root = Signer.generate()
    body = _body(
        root, [_entry("idp-key", THUMBPRINT, successor=raw_public(Signer.generate()))]
    )
    with pytest.raises(
        RevocationError, match="^revocation_list_shape:successor_on_non_key_entry$"
    ):
        RevocationState.from_lists([_resign(root, body)], {root.key_id}, list_id="rl")


def test_the_shared_vectors_hold_idp_key_lists() -> None:
    rows = {
        row["id"]: row
        for row in json.loads(
            (ROOT / "vectors" / "shared" / "revocation.json").read_text()
        )
    }
    accepted = [
        r
        for r in rows.values()
        if r["expected"].get("state", {}).get("revoked", {}).get("idp-key")
    ]
    refused = [
        r
        for r in rows.values()
        if "refused" in r["expected"]
        and any(
            e.get("kind") == "idp-key"
            for signed in r["lists"]
            for e in signed["body"].get("entries", [])
        )
    ]
    assert accepted and len(refused) >= 5


# -- the pinned chain: a reader follows the one listId its configuration names --------------------------------------


def _pinned(lists: list, roots, list_id: str):  # type: ignore[no-untyped-def]
    return RevocationState.from_lists(lists, roots, list_id=list_id)


def test_a_pinned_list_id_matches_only_its_exact_bytes() -> None:
    import probity_records.revocation as rv

    root = Signer.generate()
    cold = rv.RevocationState(roots=frozenset({root.key_id}), list_id="probity-revocations")
    for other in ("Probity-Revocations", "PROBITY-REVOCATIONS", "probity-revocations-test", "probity_revocations"):
        with pytest.raises(RevocationError, match="^revocation_list_other_chain$"):
            cold.apply(_list(root, 1, [], list_id=other))
    held = cold.apply(_list(root, 1, [], list_id="probity-revocations"))
    assert held.list_id == "probity-revocations" and held.seq == 1
    signed = rv.sign_revocation_head(root, list_id="Probity-Revocations", seq=1, head=held.head,
                                     issued_at=PAST, next_update="2000-01-01T00:05:00Z")
    got = held.currency_at(signed, 946684800 * 10**9)
    assert (got.outcome, got.code) == ("other_chain", "revocation_head_other_chain")


def test_a_pin_with_a_space_or_tab_is_refused_at_construction() -> None:
    import probity_records.revocation as rv

    roots = frozenset({Signer.generate().key_id})
    for bad in ("probity-revocations ", " probity-revocations", "probity\trevocations", "", "x" * 513,
                "probité-revocations", "probity\nrevocations"):
        with pytest.raises(ValueError):
            rv.RevocationState(roots=roots, list_id=bad)
        with pytest.raises(ValueError):
            rv.RevocationState.from_lists([], roots, list_id=bad)
    for wrong in (None, 1, b"probity-revocations", ["probity-revocations"]):
        with pytest.raises(TypeError):
            rv.RevocationState(roots=roots, list_id=wrong)
        with pytest.raises(TypeError):
            rv.RevocationState.from_lists([], roots, list_id=wrong)
    assert rv.RevocationState(roots=roots, list_id="x" * 512).list_id == "x" * 512


@pytest.mark.regression_guard("the verdicts are the base reader's own")
def test_every_base_revocation_vector_keeps_its_verdict_under_its_pin() -> None:
    import probity_records.revocation as rv

    assert rv.RevocationState.from_lists([], [], list_id="probity-revocations").seq == 0
    rows = {r["id"]: r for r in json.loads((ROOT / "vectors" / "shared" / "revocation.json").read_text())}
    base = json.loads((ROOT / "tests" / "data" / "revocation-verdicts-base.json").read_text())["revocation"]
    assert len(base) == 52 and set(base) <= set(rows)
    for vid, verdict in base.items():
        row = rows[vid]
        state = rv.RevocationState(roots=frozenset(row["roots"]), list_id=row["listId"])
        got: dict
        try:
            for index, signed in enumerate(row["lists"]):
                state = state.apply(signed)
        except RevocationError as exc:
            got = {"index": index, "refused": str(exc).split(":", 1)[0]}
        else:
            got = {"state": state.summary()}
        assert got == verdict, vid


def test_a_fresh_state_refuses_a_first_list_of_another_chain() -> None:
    import probity_records.revocation as rv

    root = Signer.generate()
    test_chain = [_list(root, 1, [], list_id="probity-revocations-test")]
    with pytest.raises(RevocationError, match="^revocation_list_other_chain$"):
        rv.RevocationState.from_lists(test_chain, [root.key_id], list_id="probity-revocations")
    with pytest.raises(TypeError):
        rv.RevocationState(roots=frozenset({root.key_id}))  # no pin: refused, never a state that installs any chain
    with pytest.raises(TypeError):
        rv.RevocationState(roots=frozenset({root.key_id}), list_id=None)
    with pytest.raises(TypeError):
        rv.RevocationState.from_lists(test_chain, [root.key_id])
    held = rv.RevocationState.from_lists(test_chain, [root.key_id], list_id="probity-revocations-test")
    assert held.summary()["listId"] == "probity-revocations-test"


def _query(row: dict) -> dict:
    import probity_records.revocation as rv

    state = rv.RevocationState.from_lists(row["lists"], row["roots"], list_id=row["listId"])
    try:
        return {"revoked": state.revoked(row["query"]["kind"], row["query"]["id"])}
    except ValueError as exc:
        return {"refused": str(exc).split(":", 1)[0]}


@pytest.mark.regression_guard("revoked() of an unknown kind already raises at the base")
def test_the_query_vectors_hold_under_this_reader() -> None:
    import probity_records.revocation as rv

    assert rv.RevocationState.from_lists([], [], list_id="probity-revocations").seq == 0
    rows = json.loads((ROOT / "vectors" / "shared" / "revocation_query.json").read_text())
    kinds = {row["query"]["kind"] for row in rows}
    assert {"Agent", "agent ", ""} <= kinds and kinds - set(REVOCATION_KINDS)
    answers = []
    for row in rows:
        got = _query(row)
        assert got == row["expected"], row["id"]
        answers.append(got)
        if row["query"]["kind"] not in REVOCATION_KINDS:
            assert got == {"refused": "unknown_revocation_kind"}, row["id"]
    assert {"revoked": True} in answers and {"revoked": False} in answers


#: The callers whose state names a chain: every call must pass ``list_id`` by keyword, except a call written inside
#: ``pytest.raises(TypeError)``, which can only prove that an unpinned state is refused and can build none.
_PINNED_CALLS = frozenset({"RevocationState", "from_lists"})


def _unpinned_calls(source: str, name: str) -> list[str]:
    import ast

    tree = ast.parse(source, filename=name)
    refused_blocks: list[tuple[int, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.With):
            for item in node.items:
                call = item.context_expr
                if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "raises"
                        and call.args and isinstance(call.args[0], ast.Name) and call.args[0].id == "TypeError"
                        and len(node.body) == 1):
                    refused_blocks.append((node.body[0].lineno, node.body[0].end_lineno or node.body[0].lineno))
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        called = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
        if called not in _PINNED_CALLS:
            continue
        if any(k.arg == "list_id" for k in node.keywords):
            continue
        if any(start <= node.lineno <= end for start, end in refused_blocks):
            continue
        found.append(f"{name}:{node.lineno}")
    return found


def test_every_caller_in_the_package_passes_the_pin() -> None:
    import probity_records.revocation as rv

    assert "list_id" in rv.RevocationState.from_lists.__code__.co_varnames[
        rv.RevocationState.from_lists.__code__.co_argcount:]
    found, read = [], 0
    for directory in ("src", "scripts", "tests"):
        for path in sorted((ROOT / directory).rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            if "RevocationState" in text or "from_lists" in text:
                read += 1
                found += _unpinned_calls(text, str(path.relative_to(ROOT)))
    assert read >= 10
    assert found == []
    planted = "state = RevocationState.from_lists(lists, roots)\nother = RevocationState(roots=r)\n"
    assert _unpinned_calls(planted, "planted.py") == ["planted.py:1", "planted.py:2"]
    hidden = "with pytest.raises(ValueError):\n    RevocationState(roots=r)\nwith pytest.raises(TypeError):\n    x = 1\n    RevocationState(roots=r)\n"
    assert _unpinned_calls(hidden, "hidden.py") == ["hidden.py:2", "hidden.py:5"]
    splat = "RevocationState(**kw)\nRevocationState.from_lists(a, b, list_id=p)\n"
    assert _unpinned_calls(splat, "splat.py") == ["splat.py:1"]
