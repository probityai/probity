"""The server nonce bound to the issuing server and replica (RFC 9449 section 8), and its use in ``check_dpop``.

Each test names what an attacker tries and what the checker answers. The shared vectors VN1 to VN15 hold the same
answers for every implementation; the TypeScript twin is test/server-nonce.test.ts.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from probity_records import refusal_codes
from probity_records.identity import b64url, unb64url
from probity_records.possession import (
    DEFAULT_SKEW,
    REPLAY_GRACE,
    check_dpop,
    cnf_for_jwk,
    public_jwk,
    sign_dpop,
)
from probity_records.server_nonce import MAX_NONCE_BYTES, NONCE_CODES, ReplicaNonce

KEY, OLD, ROGUE = bytes([0x4E]) * 32, bytes([0x4F]) * 32, bytes([0x52]) * 32
NOW = 1_795_000_000
HOLDER = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32)
JKT = cnf_for_jwk(public_jwk(HOLDER))["jkt"]
URL = "https://billing.example.com/mcp/refund"
AT = datetime.fromtimestamp(NOW, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
BODY = b"{}"


def gw(replica: str = "gw-a-2", keys: tuple[bytes, ...] = (KEY,), server: str = "gw", life_s: int = 15) -> ReplicaNonce:
    return ReplicaNonce(keys, server, replica, life_s)


def respell(nonce: str, part: int, text: str) -> str:
    parts = nonce.split(".")
    parts[part] = text
    return ".".join(parts)


def dpop(nonce: object, *, jti: str = "j-1", iat: int = NOW) -> str:
    return sign_dpop(HOLDER, "POST", URL, iat=iat, jti=jti, content=BODY, nonce=nonce)  # type: ignore[arg-type]


def check(proof: str, nonce: ReplicaNonce | None):
    return check_dpop(proof, "POST", URL, AT, expected_jkt=JKT, access_token=None, content=BODY, nonce=nonce)


def test_every_nonce_code_is_registered() -> None:
    assert all(refusal_codes.is_registered(code) for code in NONCE_CODES)
    assert len(set(NONCE_CODES)) == 7


def test_a_proof_made_for_replica_a_is_refused_at_replica_b_with_no_shared_state() -> None:
    a, b = gw("gw-a-2"), gw("gw-b-1")
    nonce = a.issue(NOW - 2)
    proof = dpop(nonce)
    found, reason = check(proof, a)
    assert reason == "ok" and found is not None and found.nonce_issued == NOW - 2
    assert check(proof, b) == (None, "possession_nonce_other_replica")  # b holds no record of a's spend


def test_an_sts_nonce_is_refused_at_the_gateway() -> None:
    sts_nonce = ReplicaNonce((KEY,), "sts", "gw-a-2").issue(NOW - 1)
    assert gw().problem(sts_nonce, NOW) == "possession_nonce_other_server"  # one key shared by both servers
    separate = ReplicaNonce((OLD,), "sts", "gw-a-2").issue(NOW - 1)
    assert gw().problem(separate, NOW) == "possession_nonce_forged"  # each server holds its own key


def test_one_nonce_has_one_spelling() -> None:
    n = gw()
    nonce = n.issue(NOW - 7)
    assert n.problem(nonce, NOW) is None
    issued = nonce.split(".")[2]
    for text in ("0" + issued, "00" + issued, "+" + issued, issued + " ", f"{int(issued):,}".replace(",", "_")):
        assert n.problem(respell(nonce, 2, text), NOW) == "possession_nonce_malformed", text
    zero = n.issue(0)
    assert zero.split(".")[2] == "0" and n.problem(zero, 0) is None
    assert n.problem(respell(zero, 2, "00"), 0) == "possession_nonce_malformed"


def test_noncanonical_tag_and_foreign_digits() -> None:
    n = gw()
    nonce = n.issue(NOW - 1)
    tag = nonce.split(".")[3]
    raw = unb64url(tag)
    last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(tag[-1])
    stray = tag[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last | 1]
    for bad in (tag + "==", tag.replace("-", "+").replace("_", "/") if "-" in tag or "_" in tag else tag + "=",
                stray, tag[:-1], b64url(raw + b"\x00"), "٢" * 22):
        assert n.problem(respell(nonce, 3, bad), NOW) == "possession_nonce_malformed", bad
    issued = nonce.split(".")[2]
    for digits in (issued[:-1] + "٢", "１" + issued[1:], issued[:-1] + "²"):
        assert n.problem(respell(nonce, 2, digits), NOW) == "possession_nonce_malformed", digits
    for name in ("GW", "gıw", "gw_a", "g.w"):
        assert n.problem(f"{name}.gw-a-2.{issued}.{tag}", NOW) == "possession_nonce_malformed", name


def test_dot_structure() -> None:
    n = gw()
    nonce = n.issue(NOW - 1)
    s, r, i, t = nonce.split(".")
    for bad in (f"{s}..{r}.{i}.{t}", nonce + ".", "." + nonce, f"{s}.{r}.{i}.{t}.x", f"{r}.{i}.{t}", "", "...",
                f"{s}.{r}.{i}.", f".{r}.{i}.{t}"):
        assert n.problem(bad, NOW) == "possession_nonce_malformed", bad
    assert n.problem(None, NOW) == "possession_nonce_missing"
    for bad in (7, b"x", ["a"], {"n": 1}, True):
        assert n.problem(bad, NOW) == "possession_nonce_malformed", bad


def test_issued_limits() -> None:
    n = gw()
    assert n.problem(n.issue(NOW + 1), NOW) == "possession_nonce_future"
    top = n.issue(10**12 - 1)
    assert n.problem(top, 10**12 - 1) is None
    tag = top.split(".")[3]
    assert n.problem(f"gw.gw-a-2.{10**12}.{tag}", 10**12) == "possession_nonce_malformed"  # thirteen digits
    with pytest.raises(ValueError):
        n.issue(10**12)
    for bad in (-1, True, 1.0):
        with pytest.raises(ValueError):
            n.issue(bad)  # type: ignore[arg-type]
    assert len(ReplicaNonce((KEY,), "s" * 16, "r" * 16).issue(10**12 - 1)) == MAX_NONCE_BYTES == 69


def test_life_and_key_bounds() -> None:
    n = gw()
    assert n.problem(n.issue(NOW - 14), NOW) is None
    assert n.problem(n.issue(NOW - 15), NOW) == "possession_nonce_stale"  # now - issued == life_s
    short = gw(life_s=1)
    assert short.problem(short.issue(NOW), NOW) is None and short.problem(short.issue(NOW - 1), NOW) == "possession_nonce_stale"
    for kwargs in ({"life_s": 16}, {"life_s": 0}, {"life_s": True}, {"keys": (KEY[:31],)}, {"keys": (KEY, OLD, ROGUE)},
                   {"keys": ()}, {"keys": [KEY]}, {"keys": ("k" * 32,)}, {"replica": "r" * 17}, {"server": "s" * 17},
                   {"replica": ""}, {"server": "GW"}, {"replica": "gw.a"}):
        with pytest.raises(ValueError):
            gw(**kwargs)  # type: ignore[arg-type]


def test_a_restarted_replica_refuses_its_previous_incarnations_nonce() -> None:
    before, after = gw("gw-a-1"), gw("gw-a-2")  # the boot counter is in the replica name
    nonce = before.issue(NOW - 3)
    proof = dpop(nonce)
    assert check(proof, before)[1] == "ok"  # spent once in the store the crash then lost
    assert check(proof, after) == (None, "possession_nonce_other_replica")


def test_rotation_accepts_the_old_key_and_issues_under_the_new() -> None:
    rotating = gw(keys=(KEY, OLD))
    old_nonce = gw(keys=(OLD,)).issue(NOW - 2)
    assert rotating.problem(old_nonce, NOW) is None
    assert rotating.issue(NOW) == gw(keys=(KEY,)).issue(NOW)  # keys[0] issues
    assert gw(keys=(KEY,)).problem(old_nonce, NOW) == "possession_nonce_forged"  # rotation over
    assert rotating.problem(gw(keys=(ROGUE,)).issue(NOW - 2), NOW) == "possession_nonce_forged"


def test_with_a_nonce_the_store_forgets_at_the_nonce_life() -> None:
    n = gw()
    found, reason = check(dpop(n.issue(NOW - 3)), n)
    assert reason == "ok" and found is not None
    assert found.replay_exp == NOW - 3 + 15 + REPLAY_GRACE  # the nonce life ends before iat + skew
    plain, reason = check(dpop(None), None)
    assert reason == "ok" and plain is not None and plain.replay_exp == NOW + DEFAULT_SKEW + REPLAY_GRACE
    assert plain.nonce_issued is None
    old_iat, reason = check(dpop(n.issue(NOW - 1), iat=NOW - DEFAULT_SKEW), n)
    assert reason == "ok" and old_iat is not None and old_iat.replay_exp == NOW + REPLAY_GRACE  # iat + skew is earlier


def test_without_a_checker_the_nonce_claim_is_not_read_and_with_one_it_is_required() -> None:
    assert check(dpop("not a nonce"), None)[1] == "ok"
    assert check(dpop(None), gw()) == (None, "possession_nonce_missing")
    assert check(dpop(7), gw()) == (None, "possession_nonce_malformed")
    forged = respell(gw().issue(NOW - 1), 3, b64url(bytes(16)))
    assert check(dpop(forged), gw()) == (None, "possession_nonce_forged")
