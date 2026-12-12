"""The signed revocation head: a root's statement that one list of one chain is the newest, until ``nextUpdate``.

A reader holding a chain at some list judges a head as exactly one of current, behind, stale, fork, expired,
other_chain or unverified, in one fixed order of checks, and admits work only under ``current``. The head is read only
through the package's strict JSON reader, is signed under its own domain (so a list is never read as a head nor a head
as a list) and is judged in integer nanoseconds against the reader's own clock, which never steps back.

Every new name is reached through the module inside a test body, so this file collects on a source that lacks them.
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import itertools
import json
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from probity_records import Signer, raw_public, sign_revocations
from probity_records import revocation as rv
from probity_records.clock import FixedClock, HighWater, SystemClock
from probity_records.core import (
    MAX_EXACT_INT,
    _b64,
    admitted_loads,
    canonical,
    sha256_hex,
)

ROOT = Path(__file__).resolve().parents[1]
SHARED = ROOT / "vectors" / "shared"
LIST_ID = "probity-revocations"
T0 = "2026-06-01T00:00:00Z"
S = 10**9
SKEW_NS = 5 * S
KEY = Signer.generate()
NEXT = Signer.generate()
OUTSIDER = Signer.generate()


def ns(t: str) -> int:
    """A whole-second UTC time in integer nanoseconds."""
    return calendar.timegm(time.strptime(t, "%Y-%m-%dT%H:%M:%SZ")) * S


def shift(t: str, seconds: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ns(t) // S + seconds))


def chain(n: int, *, list_id: str = LIST_ID, signer: Signer = KEY) -> list[dict]:
    out: list[dict] = []
    for seq in range(1, n + 1):
        out.append(sign_revocations(signer, list_id=list_id, seq=seq, issued_at=T0, entries=[],
                                    previous=out[-1] if out else None))
    return out


def state_of(lists: list[dict], *, roots: tuple[str, ...] = (KEY.key_id,), list_id: str = LIST_ID) -> Any:
    return rv.RevocationState.from_lists(lists, roots, list_id=list_id)


def head(state: Any, *, signer: Signer = KEY, issued: str = T0, window: int = 300, **body: Any) -> dict:
    """A head the publisher signs for ``state`` (any member overridden by ``body``)."""
    members = {"list_id": state.list_id, "seq": state.seq, "head": state.head, "issued_at": issued,
               "next_update": shift(issued, window)}
    members.update(body)
    return rv.sign_revocation_head(signer, **members)


def resign(body: dict, *, signer: Signer = KEY, domain: bytes | None = None) -> dict:
    """Sign a body the publisher would refuse, so a reader sees a malformed head under a valid signature."""
    domain = rv.REVOCATION_HEAD_DOMAIN if domain is None else domain
    try:
        message = domain + canonical(body)
    except (TypeError, ValueError):
        return {"body": body, "sig": _b64(bytes(64))}
    return {"body": body, "sig": _b64(signer.sign(message))}


def edit(signed: dict, **members: Any) -> dict:
    return resign({**signed["body"], **members})


def judged(state: Any, signed: Any, now: int, **kw: Any) -> tuple[str, str | None]:
    got = state.currency_at(signed, now, **kw)
    return got.outcome, got.code


def renamed(signed: dict, old: str, new: str) -> dict:
    body = dict(signed["body"])
    body[new] = body.pop(old)
    return resign(body)


UNVERIFIED_SHAPE = ("unverified", "revocation_head_shape")
UNVERIFIED_SIG = ("unverified", "revocation_head_signature_unverified")
UNVERIFIED_SIGNER = ("unverified", "revocation_head_signer_not_a_root")
CURRENT = ("current", None)


def loosen(text: str) -> str:
    """The same base64 text with a non-zero unused bit in its last digit (a second spelling of the same bytes)."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    stem = text.rstrip("=")
    last = alphabet[alphabet.index(stem[-1]) | 1]
    return stem[:-1] + last + text[len(stem):]


def head_with_marked_sig(state: Any, **body: Any) -> dict:
    """A head whose signature holds a "+" or a "/", so its base64url spelling is a different text.

    The key is new on every run, so a random signature lacks both marks about 6.5 percent of the time and its
    base64url spelling would then be the signature itself. Ed25519 is deterministic, so each window gives another
    signature; the search ends at the first one with a mark (a miss in all 200 has odds near 10^-237).
    """
    for window in range(300, 100, -1):
        signed = head(state, window=window, **body)
        if set(signed["sig"]) & {"+", "/"}:
            return signed
    raise AssertionError("no head in 200 windows has a signature with a '+' or '/'")


def distinct(original: str, *spellings: str) -> tuple[str, ...]:
    """The spellings, each proved to differ from the original, so a test of a bad spelling never judges the good text."""
    for spelling in spellings:
        assert spelling != original, "a variant equal to the good text tests nothing"
    return spellings


def test_every_other_spelling_of_a_head_member_type_digest_or_time_is_refused() -> None:
    state = state_of(chain(1))
    good = head_with_marked_sig(state)
    now = ns(T0) + S
    assert judged(state, good, now) == CURRENT
    hexdigest = state.head.split(":", 1)[1]
    shaped = [
        renamed(good, "listId", "ListId"),
        renamed(good, "nextUpdate", "nextupdate"),
        renamed(good, "issuedAt", "IssuedAt"),
        edit(good, type=rv.REVOCATION_HEAD.replace("revocation-head", "Revocation-Head")),
        edit(good, type=rv.REVOCATION_HEAD.replace("/v2/", "/v1/")),
        edit(good, type=rv.REVOCATION_LIST),
        edit(good, head="SHA256:" + hexdigest),
        edit(good, head="sha256:" + hexdigest.upper()),
        edit(good, issuedAt=T0[:-1] + "z"),
        edit(good, issuedAt=T0[:-1] + "+00:00"),
        edit(good, nextUpdate=shift(T0, 300)[:-1] + "z"),
        edit(good, issuerKey=good["body"]["issuerKey"].rstrip("=")),
        edit(good, issuerKey=base64.urlsafe_b64encode(raw_public_bytes(KEY)).decode().rstrip("=")),
        edit(good, issuerKey=loosen(good["body"]["issuerKey"])),
    ]
    for signed in shaped:
        assert judged(state, signed, now) == UNVERIFIED_SHAPE, signed["body"]
    for spelling in (LIST_ID.upper(), "Probity-Revocations"):
        assert judged(state, head(state, list_id=spelling), now) == ("other_chain", "revocation_head_other_chain")
    sig = good["sig"]
    url_unpadded = base64.urlsafe_b64encode(base64.b64decode(sig)).decode().rstrip("=")
    for spelling in distinct(sig, url_unpadded, loosen(sig)):
        assert judged(state, {"body": good["body"], "sig": spelling}, now) == UNVERIFIED_SIG


def raw_public_bytes(signer: Signer) -> bytes:
    return base64.b64decode(raw_public(signer))


def test_a_space_tab_or_newline_inside_a_head_value_is_refused() -> None:
    state = state_of(chain(1))
    good = head(state)
    now = ns(T0) + S
    for signed in (edit(good, listId=LIST_ID + " "), edit(good, listId="probity\trevocations"),
                   edit(good, issuedAt=T0.replace("T", " ")), edit(good, seq=" 1"),
                   edit(good, head=" " + state.head)):
        assert judged(state, signed, now) == UNVERIFIED_SHAPE, signed["body"]
    wrapped = good["sig"][:40] + "\n" + good["sig"][40:]
    assert judged(state, {"body": good["body"], "sig": wrapped}, now) == UNVERIFIED_SIG
    compact = canonical(good)
    assert judged(state, compact, now) == CURRENT
    assert judged(state, compact + b"x", now) == UNVERIFIED_SHAPE
    spaced = json.dumps(good, indent=2).encode()
    assert judged(state, spaced, now) == CURRENT
    assert rv.head_digest(rv.parse_revocation_head(spaced)) == rv.head_digest(good)


def test_a_duplicate_member_is_refused_and_member_order_changes_nothing() -> None:
    state = state_of(chain(1))
    good = head(state)
    now = ns(T0) + S
    compact = canonical(good)
    assert compact.startswith(b'{"body":{')
    twice_seq = compact.replace(b'{"body":{', b'{"body":{"seq":1,', 1)
    twice_next = compact.replace(b'{"body":{', b'{"body":{"nextUpdate":"' + shift(T0, 60).encode() + b'",', 1)
    for data in (twice_seq, twice_next):
        assert judged(state, data, now) == UNVERIFIED_SHAPE
        with pytest.raises(rv.RevocationError, match="^revocation_head_shape:not_i_json"):
            rv.parse_revocation_head(data)
    digest = rv.head_digest(good)
    for order in itertools.permutations(sorted(good["body"])):
        body = {name: good["body"][name] for name in order}
        data = json.dumps({"sig": good["sig"], "body": body}).encode()
        assert judged(state, data, now) == CURRENT
        assert rv.head_digest(rv.parse_revocation_head(data)) == digest


def test_an_older_head_replayed_after_a_newer_one_is_judged_by_its_own_content() -> None:
    lists = chain(2)
    one, two = state_of(lists[:1]), state_of(lists)
    lower = head(one)
    older = head(two)
    newer = head(two, issued=shift(T0, 100))
    now = ns(T0) + 150 * S
    before = judged(two, newer, now)
    assert before == CURRENT
    assert judged(two, lower, now) == ("stale", "revocation_head_stale")
    assert judged(two, older, now) == CURRENT
    end = ns(shift(T0, 300))
    assert judged(two, older, end - SKEW_NS - 1) == CURRENT
    assert judged(two, older, end - SKEW_NS) == ("expired", "revocation_head_expired")
    assert judged(two, older, end - SKEW_NS + 1) == ("expired", "revocation_head_expired")
    assert judged(two, newer, now) == before
    assert two.summary() == state_of(lists).summary()


def test_window_skew_and_expiry_edges_are_decided_on_the_stated_side() -> None:
    state = state_of(chain(1))
    full = head(state, window=300)
    assert rv.verify_revocation_head(full, state.roots) == full["body"]
    assert judged(state, full, ns(T0)) == CURRENT
    with pytest.raises(rv.RevocationError, match="^revocation_head_shape"):
        head(state, window=301)
    with pytest.raises(rv.RevocationError, match="^revocation_head_shape"):
        head(state, window=0)
    assert judged(state, edit(full, nextUpdate=shift(T0, 301)), ns(T0)) == UNVERIFIED_SHAPE
    assert judged(state, edit(full, nextUpdate=T0), ns(T0)) == UNVERIFIED_SHAPE
    assert judged(state, edit(full, nextUpdate=shift(T0, -1)), ns(T0)) == UNVERIFIED_SHAPE
    end = ns(shift(T0, 300))
    assert judged(state, full, end - SKEW_NS) == ("expired", "revocation_head_expired")
    assert judged(state, full, end - SKEW_NS - 1) == CURRENT
    issued = ns(T0)
    assert judged(state, full, issued - SKEW_NS) == CURRENT
    assert judged(state, head(state, issued=shift(T0, 1)), issued - SKEW_NS) == (
        "unverified", "revocation_head_from_future")
    assert judged(state, full, issued + 60 * S - SKEW_NS, window_s=60) == ("expired", "revocation_head_expired")
    assert judged(state, full, issued + 60 * S - SKEW_NS - 1, window_s=60) == CURRENT
    for bad, error in ((0, ValueError), (301, ValueError), (-1, ValueError), (True, TypeError), (1.5, TypeError)):
        with pytest.raises(error):
            state.currency_at(object(), ns(T0), window_s=bad)
        with pytest.raises(error):
            state.currency(object(), HighWater(FixedClock(ns(T0))), window_s=bad)
    for bad_now in (1.5, True, str(ns(T0))):
        with pytest.raises(TypeError):
            state.currency_at(full, bad_now)


def test_seq_time_and_size_at_their_limits() -> None:
    state = state_of(chain(1))
    now = ns(T0) + S
    assert judged(state, head(state, seq=1), now) == CURRENT
    top = head(state, seq=MAX_EXACT_INT)
    assert rv.verify_revocation_head(top, state.roots)["seq"] == MAX_EXACT_INT
    assert judged(state, top, now) == ("behind", "revocation_head_behind")
    good = head(state)
    for seq in (0, -1, MAX_EXACT_INT + 1, True, 1.0, "1", None):
        with pytest.raises(rv.RevocationError, match="^revocation_head_shape"):
            head(state, seq=seq)
        assert judged(state, edit(good, seq=seq), now) == UNVERIFIED_SHAPE, seq
    for bad in ("2026-02-30T00:00:00Z", "2026-06-01T23:59:60Z", "0000-01-01T00:00:00Z", "2026-6-01T00:00:00Z"):
        assert judged(state, edit(good, issuedAt=bad), now) == UNVERIFIED_SHAPE, bad
        assert judged(state, edit(good, nextUpdate=bad), now) == UNVERIFIED_SHAPE, bad
    compact = canonical(good)
    at_cap = compact + b" " * (rv.MAX_HEAD_BYTES - len(compact))
    assert len(at_cap) == rv.MAX_HEAD_BYTES == 4096
    assert judged(state, at_cap, now) == CURRENT
    assert judged(state, at_cap + b" ", now) == UNVERIFIED_SHAPE
    assert judged(state, bytearray(compact), now) == CURRENT
    assert judged(state, memoryview(compact), now) == CURRENT


def test_a_reader_that_misses_three_heads_stays_current() -> None:
    assert rv.HEAD_RESIGN_S == 75 == rv.MAX_HEAD_WINDOW_S // 4
    assert (rv.MAX_HEAD_WINDOW_S, rv.MAX_SKEW_S, rv.MAX_HEAD_BYTES) == (300, 5, 4096)
    state = state_of(chain(1))
    signed = head(state, window=rv.MAX_HEAD_WINDOW_S)
    assert judged(state, signed, ns(T0) + 3 * rv.HEAD_RESIGN_S * S) == CURRENT
    assert judged(state, signed, ns(T0) + 295 * S) == ("expired", "revocation_head_expired")


def test_threads_judging_one_state_get_one_answer_while_its_chain_grows() -> None:
    lists = chain(2)
    one = state_of(lists[:1])
    signed = head(one)
    now = ns(T0) + 10 * S
    clock = FixedClock(now)
    shared = HighWater(clock)
    expected_one = one.currency_at(signed, now)
    expected_two = one.apply(lists[1]).currency_at(signed, now)
    assert (expected_one.outcome, expected_two.outcome) == ("current", "stale")
    failures: list[str] = []
    start = threading.Barrier(21)

    def judge() -> None:
        start.wait()
        seen = 0
        for _ in range(60):
            mark = shared.now()
            if mark < seen:
                failures.append(f"HighWater went back: {mark} < {seen}")
            seen = mark
            if one.currency_at(signed, now) != expected_one or one.currency(signed, shared) != expected_one:
                failures.append("one state, two answers")

    def grow() -> None:
        start.wait()
        for _ in range(60):
            two = one.apply(lists[1])
            if two.currency_at(signed, now) != expected_two:
                failures.append("the grown state answered otherwise")

    def step() -> None:
        start.wait()
        for i in range(60):
            clock.step_wall(S if i % 2 == 0 else -S)

    threads = [threading.Thread(target=judge) for _ in range(16)]
    threads += [threading.Thread(target=grow) for _ in range(4)]
    threads.append(threading.Thread(target=step))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert failures == []
    assert one.seq == 1 and one.currency_at(signed, now) == expected_one


def test_a_stdlib_reader_recomputes_the_head_digest_and_signed_bytes() -> None:
    domain = rv.REVOCATION_HEAD_DOMAIN
    assert domain == b"probity-revocation-head-v1\x00"
    rows = json.loads((SHARED / "revocation_head.json").read_text(encoding="utf-8"))
    read = 0
    for row in rows:
        if "head" not in row or "headDigest" not in row:  # a head that does not verify has no digest to recompute
            continue
        body = row["head"]["body"]
        data = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        assert "sha256:" + hashlib.sha256(data).hexdigest() == rv.head_digest(row["head"]), row["id"]
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(body["issuerKey"], validate=True))
        key.verify(base64.b64decode(row["head"]["sig"], validate=True), b"probity-revocation-head-v1\x00" + data)
        read += 1
    assert read >= 8


def test_the_head_vectors_hold_under_this_reader() -> None:
    assert rv.HEAD_OUTCOMES
    rows = json.loads((SHARED / "revocation_head.json").read_text(encoding="utf-8"))
    outcomes, codes, refused = set(), set(), set()
    for row in rows:
        state = rv.RevocationState.from_lists(row["lists"], row["roots"], list_id=row["listId"])
        presented = base64.b64decode(row["headBytes"]) if "headBytes" in row else row["head"]
        kw = {"window_s": row["windowS"]} if "windowS" in row else {}
        if "refused" in row["expected"]:
            error = {"window_s_out_of_range": ValueError, "window_s_not_an_exact_integer": TypeError}[
                row["expected"]["refused"]]
            with pytest.raises(error):
                state.currency_at(presented, int(row["nowNs"]), **kw)
            refused.add(row["expected"]["refused"])
            continue
        got = state.currency_at(presented, int(row["nowNs"]), **kw)
        assert {"currency": got.outcome, "code": got.code} == row["expected"], row["id"]
        outcomes.add(got.outcome)
        codes.add(got.code)
        # the digest a record names is on the row exactly when the head reads and verifies; both readers recompute it
        try:
            rv.verify_revocation_head(presented, state.roots)
        except rv.RevocationError:
            assert "headDigest" not in row, row["id"]
        else:
            parsed = rv.parse_revocation_head(presented) if isinstance(presented, bytes) else presented
            assert row["headDigest"] == rv.head_digest(parsed), row["id"]
    assert outcomes == set(rv.HEAD_OUTCOMES)
    assert codes == {None, *rv.HEAD_REFUSAL_CODES}
    assert refused == {"window_s_out_of_range", "window_s_not_an_exact_integer"}


_STAGES = (
    ("admitted_loads", "revocation_head_shape"),
    ("unb64", "revocation_head_shape"),
    ("canonical", "revocation_head_shape"),
    ("_epoch_s", "revocation_head_shape"),
    ("load_public", "revocation_head_signer_not_a_root"),
    ("key_id", "revocation_head_signer_not_a_root"),
)


class _KeyThatFails:
    """A verifying key whose ``verify`` raises ``error`` and that otherwise answers as ``key`` does."""

    def __init__(self, key: Ed25519PublicKey, error: BaseException) -> None:
        self._key, self._error = key, error

    def public_bytes(self, *args: Any) -> bytes:
        return self._key.public_bytes(*args)

    def verify(self, *args: Any) -> None:
        raise self._error


def test_every_exception_inside_a_head_check_ends_unverified(monkeypatch: pytest.MonkeyPatch) -> None:
    state = state_of(chain(1))
    good = head(state)
    data = canonical(good)
    now = ns(T0) + S
    assert judged(state, data, now) == CURRENT
    for error in (RuntimeError("down"), ValueError("bad"), KeyError("gone"), TypeError("wrong")):
        for name, code in _STAGES:
            def fail(*_args: Any, _error: BaseException = error, **_kw: Any) -> Any:
                raise _error

            with monkeypatch.context() as patch:
                patch.setattr(rv, name, fail)
                assert judged(state, data, now) == ("unverified", code), (name, error)
        real = rv.load_public
        with monkeypatch.context() as patch:
            patch.setattr(rv, "load_public", lambda raw, _e=error, _real=real: _KeyThatFails(_real(raw), _e))
            assert judged(state, data, now) == UNVERIFIED_SIG, error
    assert judged(state, data, now) == CURRENT

    class Broken:
        def now(self) -> int:
            raise RuntimeError("clock unreadable")

    with pytest.raises(RuntimeError, match="clock unreadable"):
        state.currency(good, HighWater(Broken()))


def test_a_head_past_its_window_is_expired_whatever_the_lists_say() -> None:
    lists = chain(3)
    state = state_of(lists)
    last = head(state)
    past = ns(shift(T0, 300))
    assert judged(state, last, past) == ("expired", "revocation_head_expired")
    assert judged(state_of(lists), last, past) == ("expired", "revocation_head_expired")
    assert judged(state_of(list(reversed(lists))), last, past) == ("expired", "revocation_head_expired")
    refolded = state_of(lists[:2]).apply(lists[2])
    assert judged(refolded, last, past) == ("expired", "revocation_head_expired")
    assert judged(refolded, last, past + 3600 * S) == ("expired", "revocation_head_expired")
    grown = state.apply(sign_revocations(KEY, list_id=LIST_ID, seq=4, issued_at=shift(T0, 400), entries=[],
                                         previous=lists[2]))
    assert judged(grown, last, past) == ("stale", "revocation_head_stale")


def test_a_mirror_serving_the_held_list_never_renews_currency() -> None:
    lists = chain(2)
    state = state_of(lists)
    earlier = head(state_of(lists[:1]))
    cached = head(state)
    after = ns(shift(T0, 300))
    assert judged(state, cached, after) == ("expired", "revocation_head_expired")
    assert judged(state, earlier, after) == ("stale", "revocation_head_stale")
    assert judged(state, earlier, ns(T0)) == ("stale", "revocation_head_stale")
    resigned = head(state, issued=shift(T0, 280))
    assert judged(state, resigned, after) == CURRENT


def test_a_head_naming_this_seq_with_another_digest_is_a_fork_even_when_expired() -> None:
    lists = chain(2)
    state = state_of(lists)
    forked = head(state, head="sha256:" + "0" * 64)
    fork = ("fork", "revocation_head_fork")
    assert judged(state, forked, ns(T0)) == fork
    assert judged(state, forked, ns(shift(T0, 3600))) == fork
    assert judged(state_of([lists[1], lists[0]]), forked, ns(shift(T0, 3600))) == fork
    other = state_of([sign_revocations(KEY, list_id=LIST_ID, seq=1, issued_at=T0,
                                       entries=[{"kind": "agent", "id": "agent:one", "revokedAt": T0}])])
    assert judged(other, head(state_of(lists[:1])), ns(T0)) == fork


def test_a_state_folded_from_a_prefix_is_behind_a_head_of_the_whole_chain() -> None:
    lists = chain(4)
    whole = head(state_of(lists))
    behind = ("behind", "revocation_head_behind")
    assert judged(state_of(lists[:2]), whole, ns(T0)) == behind
    assert judged(state_of([]), whole, ns(T0)) == behind
    cold = rv.RevocationState(roots=frozenset({KEY.key_id}), list_id=LIST_ID)
    assert cold.seq == 0
    assert judged(cold, whole, ns(T0)) == behind
    assert judged(cold, whole, ns(shift(T0, 3600))) == behind


def test_a_head_signed_by_a_key_that_is_not_a_root_of_this_state_is_unverified() -> None:
    one = sign_revocations(KEY, list_id=LIST_ID, seq=1, issued_at=T0, entries=[])
    rotate = sign_revocations(KEY, list_id=LIST_ID, seq=2, issued_at=T0, previous=one, entries=[
        {"kind": "key", "id": KEY.key_id, "revokedAt": T0, "reason": "rotation", "successor": raw_public(NEXT)}])
    before, after = state_of([one]), state_of([one, rotate])
    assert after.roots == frozenset({NEXT.key_id})
    now = ns(T0)
    assert judged(before, head(before, signer=OUTSIDER), now) == UNVERIFIED_SIGNER
    assert judged(after, head(after, signer=KEY), now) == UNVERIFIED_SIGNER
    assert judged(before, head(after, signer=NEXT), now) == UNVERIFIED_SIGNER
    assert judged(before, head(before, signer=NEXT), now) == UNVERIFIED_SIGNER
    assert judged(after, head(after, signer=NEXT), now) == CURRENT
    assert judged(after, head(before, signer=NEXT), now) == ("stale", "revocation_head_stale")
    with pytest.raises(rv.RevocationError, match="^revocation_head_signer_not_a_root"):
        rv.verify_revocation_head(head(after, signer=KEY), after.roots)


def test_a_clock_stepped_back_never_reopens_an_expired_head() -> None:
    state = state_of(chain(1))
    signed = head(state)
    clock = FixedClock(ns(shift(T0, 400)))
    reader = HighWater(clock)
    assert state.currency(signed, reader).outcome == "expired"
    clock.step_wall(-300 * S)
    assert clock.now() == ns(shift(T0, 100))
    assert state.currency(signed, reader) == rv.HeadCurrency("expired", "revocation_head_expired")
    assert state.currency_at(signed, clock.now()) == rv.HeadCurrency("current", None)
    assert state.currency_at(signed, clock.now()).current is True
    assert state.currency(signed, reader).current is False
    for wrong in (clock, SystemClock(), None, ns(T0)):
        with pytest.raises(TypeError):
            state.currency(signed, wrong)


def test_a_list_is_never_read_as_a_head_nor_a_head_as_a_list() -> None:
    lists = chain(1)
    state = state_of(lists)
    signed = head(state)
    now = ns(T0)
    assert judged(state, lists[0], now) == UNVERIFIED_SHAPE
    assert judged(state, canonical(lists[0]), now) == UNVERIFIED_SHAPE
    with pytest.raises(rv.RevocationError, match="^revocation_list_shape"):
        state.apply(signed)
    under_list_domain = resign(signed["body"], domain=rv.REVOCATION_DOMAIN)
    assert judged(state, under_list_domain, now) == UNVERIFIED_SIG
    body = lists[0]["body"]
    under_head_domain = {"body": body, "sig": _b64(KEY.sign(rv.REVOCATION_HEAD_DOMAIN + canonical(body)))}
    cold = rv.RevocationState(roots=frozenset({KEY.key_id}), list_id=LIST_ID)
    with pytest.raises(rv.RevocationError, match="^revocation_list_signature_unverified"):
        cold.apply(under_head_domain)
    assert rv.REVOCATION_HEAD_DOMAIN != rv.REVOCATION_DOMAIN


def test_a_head_wrong_in_several_ways_gets_the_first_outcome_of_the_one_order() -> None:
    lists = chain(2)
    state = state_of(lists)
    late = ns(shift(T0, 3600))
    table = [
        (head(state, list_id="probity-revocations-test"), late, ("other_chain", "revocation_head_other_chain")),
        (head(state, seq=3, head="sha256:" + "1" * 64), late, ("behind", "revocation_head_behind")),
        (head(state, head="sha256:" + "2" * 64), late, ("fork", "revocation_head_fork")),
        (head(state, seq=1), late, ("stale", "revocation_head_stale")),
        (head(state, list_id="other", issued=shift(T0, 7200)), late, ("unverified", "revocation_head_from_future")),
        (head(state, signer=OUTSIDER, list_id="other"), late, UNVERIFIED_SIGNER),
        (edit(head(state, signer=OUTSIDER), seq=0), late, UNVERIFIED_SHAPE),
        ({"body": head(state, list_id="other")["body"], "sig": _b64(bytes(64))}, late, UNVERIFIED_SIG),
    ]
    for signed, now, expected in table:
        assert judged(state, signed, now) == expected, signed["body"]
    summary = state.summary()
    good = head(state)
    assert (good["body"]["listId"], good["body"]["seq"], good["body"]["head"]) == (
        summary["listId"], summary["seq"], summary["head"])
    assert judged(state, good, ns(T0)) == CURRENT
    assert sha256_hex(canonical(good["body"])) == rv.head_digest(good).split(":", 1)[1]


FLOAT_SPELLINGS = (b"2.0", b"2e0", b"2E0", b"2.0e0", b"0.2e1", b"20e-1", b"2.00", b"2E+0")


def test_a_float_spelled_seq_in_head_or_list_bytes_is_shape_in_both_readers() -> None:
    lists = chain(2)
    state = state_of(lists)
    now = ns(T0) + S
    good = head(state)
    compact = canonical(good)
    assert b'"seq":2,' in compact and judged(state, compact, now) == CURRENT
    for spelling in FLOAT_SPELLINGS:
        spelled = compact.replace(b'"seq":2,', b'"seq":' + spelling + b",")
        assert spelled != compact
        # JCS prints every one of them 2, so the root's signature holds: the refusal is the shape, not the signature
        assert judged(state, spelled, now) == UNVERIFIED_SHAPE, spelling
        with pytest.raises(rv.RevocationError, match="^revocation_head_shape"):
            rv.parse_revocation_head(spelled)
    ahead = canonical(head(state, seq=3))
    assert judged(state, ahead, now) == ("behind", "revocation_head_behind")
    assert judged(state, ahead.replace(b'"seq":3,', b'"seq":3.0,'), now) == UNVERIFIED_SHAPE
    # the same in a list: the first and a later list, read from bytes as a received document is
    first_bytes, second_bytes = canonical(lists[0]), canonical(lists[1])
    for spelling in (b"1.0", b"1e0"):
        spelled = admitted_loads(first_bytes.replace(b'"seq":1,', b'"seq":' + spelling + b","))
        assert type(spelled["body"]["seq"]) is float
        with pytest.raises(rv.RevocationError, match="^revocation_list_shape"):
            rv.RevocationState(roots=frozenset({KEY.key_id}), list_id=LIST_ID).apply(spelled)
    for spelling in FLOAT_SPELLINGS:
        spelled = admitted_loads(second_bytes.replace(b'"seq":2,', b'"seq":' + spelling + b","))
        with pytest.raises(rv.RevocationError, match="^revocation_list_shape"):
            state_of(lists[:1]).apply(spelled)
    assert state_of(lists[:1]).apply(admitted_loads(second_bytes)).seq == 2
    # the shared rows hold the second reader to the same verdicts
    heads = {r["id"]: r for r in json.loads((SHARED / "revocation_head.json").read_text(encoding="utf-8"))}
    for vid in ("RH27", "RH28", "RH29", "RH30"):
        assert heads[vid]["expected"] == {"code": "revocation_head_shape", "currency": "unverified"}, vid
    assert b'"seq":2.0,' in base64.b64decode(heads["RH27"]["headBytes"])
    assert b'"seq":2e0,' in base64.b64decode(heads["RH28"]["headBytes"])
    assert type(heads["RH29"]["head"]["body"]["seq"]) is float
    rows = {r["id"]: r for r in json.loads((SHARED / "revocation.json").read_text(encoding="utf-8"))}
    assert rows["RL55"]["expected"] == {"index": 0, "refused": "revocation_list_shape"}
    assert rows["RL56"]["expected"] == {"index": 1, "refused": "revocation_list_shape"}
    assert type(rows["RL56"]["lists"][1]["body"]["seq"]) is float


def test_a_head_signed_for_less_than_the_window_expires_at_its_next_update() -> None:
    state = state_of(chain(1))
    issued = ns(T0)
    short = head(state, window=60)
    # under the default reader window of 300 s the signed 60 s decides: expired at issuedAt + 60 s - skew, current 1 ns before
    assert judged(state, short, issued + 60 * S - SKEW_NS) == ("expired", "revocation_head_expired")
    assert judged(state, short, issued + 60 * S - SKEW_NS - 1) == CURRENT
    assert judged(state, short, issued + 60 * S - SKEW_NS, window_s=300) == ("expired", "revocation_head_expired")
    assert judged(state, short, issued + 60 * S - SKEW_NS - 1, window_s=120) == CURRENT
    # a reader window shorter than the signed one decides instead: the earlier of the two ends the head
    assert judged(state, short, issued + 30 * S - SKEW_NS, window_s=30) == ("expired", "revocation_head_expired")
    assert judged(state, short, issued + 30 * S - SKEW_NS - 1, window_s=30) == CURRENT
    assert judged(state, short, issued + 55 * S, window_s=300) == ("expired", "revocation_head_expired")
    for signed_s in (1, 2, 59, 61, 299):
        signed = head(state, window=signed_s)
        end = issued + signed_s * S
        assert judged(state, signed, end - SKEW_NS) == ("expired", "revocation_head_expired"), signed_s
        assert judged(state, signed, end - SKEW_NS - 1) == CURRENT, signed_s
    rows = {r["id"]: r for r in json.loads((SHARED / "revocation_head.json").read_text(encoding="utf-8"))}
    assert rows["RH25"]["expected"] == {"code": "revocation_head_expired", "currency": "expired"}
    assert rows["RH26"]["expected"] == {"code": None, "currency": "current"}
    assert "windowS" not in rows["RH25"] and "windowS" not in rows["RH26"]
    assert int(rows["RH25"]["nowNs"]) == int(rows["RH26"]["nowNs"]) + 1


def test_a_malformed_sig_is_signature_unverified_and_a_sig_that_is_not_text_is_shape() -> None:
    state = state_of(chain(1))
    now = ns(T0) + S
    good = head_with_marked_sig(state)
    sig = good["sig"]
    unverified = [
        "not base64!", "", "AAAA", _b64(bytes(63)), _b64(bytes(65)),
        *distinct(sig, sig.rstrip("="), loosen(sig), base64.urlsafe_b64encode(base64.b64decode(sig)).decode(),
                  sig + "\n", " " + sig),
    ]
    for bad in unverified:
        assert judged(state, {"body": good["body"], "sig": bad}, now) == UNVERIFIED_SIG, repr(bad)
        with pytest.raises(rv.RevocationError, match="^revocation_head_signature_unverified$"):
            rv.verify_revocation_head({"body": good["body"], "sig": bad}, state.roots)
    for bad in (7, None, True, 1.5, [], {}, b"x"):
        assert judged(state, {"body": good["body"], "sig": bad}, now) == UNVERIFIED_SHAPE, repr(bad)
    assert judged(state, {"body": good["body"]}, now) == UNVERIFIED_SHAPE
    # a key that is no root is the failure, whatever its signature says
    outsider = head(state, signer=OUTSIDER)
    assert judged(state, {"body": outsider["body"], "sig": _b64(bytes(64))}, now) == UNVERIFIED_SIGNER
    assert judged(state, {"body": outsider["body"], "sig": "not base64!"}, now) == UNVERIFIED_SIGNER


def test_every_step_of_the_one_order_decides_before_every_later_step() -> None:
    state = state_of(chain(2))
    other = "probity-revocations-test"
    late = ns(shift(T0, 3600))
    garbage = _b64(bytes(64))
    future = shift(T0, 7200)
    ahead = {"seq": 3, "head": "sha256:" + "1" * 64}
    fork = {"head": "sha256:" + "2" * 64}
    steps = [
        (resign({**head(state, signer=OUTSIDER)["body"], "seq": 0}, signer=OUTSIDER), ns(T0), UNVERIFIED_SHAPE),
        ({"body": head(state, signer=OUTSIDER)["body"], "sig": garbage}, ns(T0), UNVERIFIED_SIGNER),
        (head(state, signer=OUTSIDER, issued=future), ns(T0), UNVERIFIED_SIGNER),
        ({"body": head(state, list_id=other, issued=future)["body"], "sig": garbage}, ns(T0), UNVERIFIED_SIG),
        (head(state, list_id=other, issued=future), ns(T0), ("unverified", "revocation_head_from_future")),
        (head(state, list_id=other, **ahead), late, ("other_chain", "revocation_head_other_chain")),
        (head(state, list_id=other, **fork), late, ("other_chain", "revocation_head_other_chain")),
        (head(state, list_id=other, seq=1), late, ("other_chain", "revocation_head_other_chain")),
        (head(state, list_id=other), late, ("other_chain", "revocation_head_other_chain")),
        (head(state, **fork), late, ("fork", "revocation_head_fork")),
        (head(state, **ahead), late, ("behind", "revocation_head_behind")),
        (head(state, seq=1), late, ("stale", "revocation_head_stale")),
        (head(state), late, ("expired", "revocation_head_expired")),
        (head(state), ns(T0), CURRENT),
    ]
    for signed, now, expected in steps:
        assert judged(state, signed, now) == expected, signed["body"]
    # the shared rows give the second reader each step
    rows = {r["id"]: r for r in json.loads((SHARED / "revocation_head.json").read_text(encoding="utf-8"))}
    for vid in ("RH31", "RH32", "RH33", "RH34", "RH35", "RH36", "RH37", "RH38", "RH39", "RH40", "RH41"):
        assert vid in rows, vid


def test_the_byte_cap_and_the_window_refusals_are_rows_both_readers_judge() -> None:
    # this reader first: the cap and the window refusals, before any vector file is read
    state = state_of(chain(1))
    compact = canonical(head(state))
    now = ns(T0) + S
    assert judged(state, compact + b" " * (rv.MAX_HEAD_BYTES - len(compact)), now) == CURRENT
    assert judged(state, compact + b" " * (rv.MAX_HEAD_BYTES + 1 - len(compact)), now) == UNVERIFIED_SHAPE
    for window, error in ((0, ValueError), (301, ValueError), (-1, ValueError), (1.5, TypeError), (True, TypeError),
                          ("60", TypeError)):
        with pytest.raises(error):
            state.currency_at(compact, now, window_s=window)
    rows = {r["id"]: r for r in json.loads((SHARED / "revocation_head.json").read_text(encoding="utf-8"))}
    at_cap, over = base64.b64decode(rows["RH49"]["headBytes"]), base64.b64decode(rows["RH50"]["headBytes"])
    assert (len(at_cap), len(over)) == (rv.MAX_HEAD_BYTES, rv.MAX_HEAD_BYTES + 1) == (4096, 4097)
    assert rows["RH49"]["expected"]["currency"] == "current"
    assert rows["RH50"]["expected"] == {"code": "revocation_head_shape", "currency": "unverified"}
    windows = {repr(r["windowS"]): r["expected"]["refused"] for r in rows.values() if "refused" in r["expected"]}
    assert windows == {"0": "window_s_out_of_range", "301": "window_s_out_of_range", "-1": "window_s_out_of_range",
                       "1.5": "window_s_not_an_exact_integer", "True": "window_s_not_an_exact_integer",
                       "'60'": "window_s_not_an_exact_integer"}
    # a window refusal reads no head, so it carries no digest
    assert all("headDigest" not in r for r in rows.values() if "refused" in r["expected"])


TWIN = ROOT.parents[1] / "node" / "probity-records-verify" / "src"
# The twin reads the vector file as it reads any received document: through parsePy, which keeps a number's spelling.
_TWIN_JUDGE = """
Promise.all([import(process.argv[1]), import(process.argv[2])]).then(([rev, verify]) => {
  const fs = require("node:fs");
  const ids = JSON.parse(process.argv[4]);
  const got = {};
  for (const row of verify.parsePy(fs.readFileSync(process.argv[3], "utf8"))) {
    if (!ids.includes(row.id)) continue;
    let state = rev.newRevocationState(row.roots, row.listId);
    for (const signed of row.lists) state = rev.applyRevocationList(state, signed);
    const presented = "headBytes" in row ? new Uint8Array(Buffer.from(row.headBytes, "base64")) : row.head;
    try {
      const c = rev.revocationCurrencyAt(state, presented, BigInt(row.nowNs), row.windowS ?? undefined);
      got[row.id] = { code: c.code, currency: c.outcome };
    } catch (e) {
      got[row.id] = { raised: e.constructor.name };
    }
  }
  fs.writeFileSync(process.argv[5], JSON.stringify(got));
});
"""


def _twin_verdicts(ids: list[str], tmp_path: Path) -> dict[str, dict]:
    """The TypeScript twin's currency and code on the named rows of revocation_head.json."""
    out = tmp_path / "twin.json"
    done = subprocess.run(["node", "-e", _TWIN_JUDGE, str(TWIN / "revocation.ts"), str(TWIN / "verify.ts"),
                           str(SHARED / "revocation_head.json"), json.dumps(ids), str(out)],
                          capture_output=True, text=True, check=False)  # fmt: skip
    assert done.returncode == 0, f"the TypeScript twin did not run: {done.stderr[-800:]}"
    return json.loads(out.read_text(encoding="utf-8"))


def _rows_by_id() -> dict[str, dict]:
    return {r["id"]: r for r in json.loads((SHARED / "revocation_head.json").read_text(encoding="utf-8"))}


def _python_verdict(row: dict) -> dict:
    state = rv.RevocationState.from_lists(row["lists"], row["roots"], list_id=row["listId"])
    presented = base64.b64decode(row["headBytes"]) if "headBytes" in row else row["head"]
    kw = {"window_s": row["windowS"]} if "windowS" in row else {}
    got = state.currency_at(presented, int(row["nowNs"]), **kw)
    return {"code": got.code, "currency": got.outcome}


def test_a_head_one_ns_before_its_expiry_is_current_in_both_readers(tmp_path: Path) -> None:
    # this reader first: under a reader window of 60 s the head ends at issuedAt + 60 s whatever it was signed for
    state = state_of(chain(2))
    signed = head(state)
    boundary = ns(T0) + 60 * S - SKEW_NS
    assert judged(state, signed, boundary, window_s=60) == ("expired", "revocation_head_expired")
    assert judged(state, signed, boundary - 1, window_s=60) == CURRENT
    # the shared pair: the boundary row and the row one nanosecond before it, the same head under the same window
    rows = _rows_by_id()
    at, before = rows["RH22"], rows["RH57"]
    assert at["head"] == before["head"] and at["windowS"] == before["windowS"] == 60
    assert int(at["nowNs"]) == int(before["nowNs"]) + 1
    end = ns(at["head"]["body"]["issuedAt"]) + 60 * S
    assert int(at["nowNs"]) == end - SKEW_NS
    assert ns(at["head"]["body"]["nextUpdate"]) > end  # the signed arm ends later, so the reader's arm decides
    assert at["expected"] == {"code": "revocation_head_expired", "currency": "expired"}
    assert before["expected"] == {"code": None, "currency": "current"}
    twin = _twin_verdicts(["RH22", "RH57"], tmp_path)
    for vid in ("RH22", "RH57"):
        assert _python_verdict(rows[vid]) == rows[vid]["expected"], vid
        assert twin[vid] == rows[vid]["expected"], vid


# The string spellings of a signature that the format refuses as an unverified signature, beyond RH42 to RH45: the
# base64url alphabet, non-zero padding bits, a newline after it, a space before it, the empty string, and a newline
# or a space inside it.
SIG_FORMS = {
    "RH58": lambda sig: base64.urlsafe_b64encode(base64.b64decode(sig)).decode(),
    "RH59": loosen,
    "RH60": lambda sig: sig + "\n",
    "RH61": lambda sig: " " + sig,
    "RH62": lambda sig: "",
    "RH63": lambda sig: sig[:76] + "\n" + sig[76:],
    "RH64": lambda sig: sig[:44] + " " + sig[44:],
}


def test_five_sig_forms_each_give_their_d3_code_in_both_readers(tmp_path: Path) -> None:
    # this reader first: each form is the signature's failure under a root, and the signer's under a key that is none
    state = state_of(chain(1))
    now = ns(T0) + S
    good = head_with_marked_sig(state)
    outsider = head(state, signer=OUTSIDER)
    for vid, form in SIG_FORMS.items():
        spelled = form(good["sig"])
        assert isinstance(spelled, str) and spelled != good["sig"], vid
        assert judged(state, {"body": good["body"], "sig": spelled}, now) == UNVERIFIED_SIG, vid
        assert judged(state, {"body": outsider["body"], "sig": form(outsider["sig"])}, now) == UNVERIFIED_SIGNER, vid
    # the shared rows: each spells the signature of the current head RH01 one of these ways, and both readers refuse it
    rows = _rows_by_id()
    current = rows["RH01"]["head"]
    for vid, form in SIG_FORMS.items():
        assert rows[vid]["head"] == {"body": current["body"], "sig": form(current["sig"])}, vid
        assert rows[vid]["expected"] == {"code": "revocation_head_signature_unverified", "currency": "unverified"}, vid
        assert "headDigest" not in rows[vid], vid
    twin = _twin_verdicts(sorted(SIG_FORMS), tmp_path)
    for vid in SIG_FORMS:
        assert _python_verdict(rows[vid]) == rows[vid]["expected"], vid
        assert twin[vid] == rows[vid]["expected"], vid
