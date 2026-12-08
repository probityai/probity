"""The Token Status List reader (JWT form): only status 0 inside the list's window reads valid.

The module under test is imported inside each test, so on a tree without it every test fails on its own.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
import zlib
from pathlib import Path
from types import ModuleType
from typing import Any

DATA = Path(__file__).resolve().parent / "data" / "agent-credential"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"agent_credential_{name}", DATA / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


GEN = _load("generate")
PUBLISHED = json.loads((DATA / "published-vectors.json").read_text(encoding="utf-8"))


def _judge(world: Any, token: str | None, idx: int = GEN.IDX, at: int = GEN.T, uri: str = GEN.URI,
           **kw: Any) -> tuple[str, str]:
    from agent_evidence_verify import sd_jwt, status_list
    keys = [sd_jwt.key_from_jwk(world.issuer.jwk)]
    outcome = status_list.judge(token, keys, status_list.Reference(idx, uri), at, **kw)
    return outcome.state, outcome.reason


def test_index_range_bit_widths_and_the_decompressed_size_bound() -> None:
    from agent_evidence_verify import status_list
    # The draft's worked examples and its 2**20-entry test vectors, every set index and its neighbours.
    for worked in PUBLISHED["status_list"]["worked"]:
        data = status_list.decompress(worked["lst"])
        bits = worked["bits"]
        assert [status_list.slot_value(data, bits, i) for i in range(len(worked["statuses"]))] == worked["statuses"]
    for vector in PUBLISHED["status_list"]["vectors"]:
        data = status_list.decompress(vector["lst"])
        bits = vector["bits"]
        assert len(data) * 8 == vector["size"] * bits
        for idx, value in vector["set"].items():
            assert status_list.slot_value(data, bits, int(idx)) == value
            if int(idx) + 1 < vector["size"] and str(int(idx) + 1) not in vector["set"]:
                assert status_list.slot_value(data, bits, int(idx) + 1) == 0
        assert status_list.slot_value(data, bits, vector["size"] - 1) == 0
        assert status_list.slot_value(data, bits, vector["size"]) is None
    world = GEN.World()
    for bits in (1, 2, 4, 8):
        size = 16
        top = (1 << bits) - 1
        token = world.status_token({0: 0, size - 1: min(top, 1)}, bits=bits, size=size)
        assert _judge(world, token, idx=0) == ("valid", "status_valid"), bits
        assert _judge(world, token, idx=size - 1)[1] == ("status_invalid"), bits
        assert _judge(world, token, idx=size) == ("refused", "status_index_out_of_range"), bits
        assert _judge(world, token, idx=2**53 - 1) == ("refused", "status_index_out_of_range"), bits
    for bits in (0, 3, 5, 16, True, 1.0, "1"):
        assert _judge(world, _bits_token(world, bits)) == ("refused", "status_list_malformed"), bits
    # The decompressed-size bound: at the bound admitted, one byte over refused, a bomb never expanded past it.
    bound = 4096
    assert _judge(world, world.status_token(raw=bytes(bound), bits=8), max_bytes=bound)[0] == "valid"
    assert _judge(world, world.status_token(raw=bytes(bound + 1), bits=8), max_bytes=bound) == (
        "refused", "status_list_too_large")
    assert status_list.MAX_LIST_BYTES == 1 << 24
    at_default = world.status_token(raw=bytes(status_list.MAX_LIST_BYTES), bits=8)
    assert _judge(world, at_default)[0] == "valid"
    over_default = world.status_token(raw=bytes(status_list.MAX_LIST_BYTES + 1), bits=8)
    assert _judge(world, over_default) == ("refused", "status_list_too_large")


def _bits_token(world: Any, bits: Any) -> str:
    token = world.status_token(bits=1)
    head, body, _ = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    claims["status_list"]["bits"] = bits
    return GEN.jws({"alg": world.issuer.alg, "typ": "statuslist+jwt"}, claims, world.issuer)


def test_a_stale_malformed_out_of_range_or_foreign_status_list_a_status_other_than_0_or_a_holder_chosen_evidence_time_never_reads_valid() -> None:  # noqa: E501
    world = GEN.World()
    iat, ttl = GEN.T - 60, 3600
    good = world.status_token({GEN.IDX + 1: 1}, iat=iat, ttl=ttl)
    assert _judge(world, good) == ("valid", "status_valid")
    # The window edges: iat <= T < iat + ttl, and T < exp.
    assert _judge(world, good, at=iat)[0] == "valid"
    assert _judge(world, good, at=iat + ttl - 1)[0] == "valid"
    assert _judge(world, good, at=iat + ttl) == ("cannot_tell", "status_list_stale")
    assert _judge(world, good, at=iat - 1) == ("cannot_tell", "status_list_stale")
    with_exp = world.status_token(iat=iat, ttl=None, exp=GEN.T + 1)
    assert _judge(world, with_exp)[0] == "valid"
    assert _judge(world, with_exp, at=GEN.T + 1) == ("cannot_tell", "status_list_stale")
    both = world.status_token(iat=iat, ttl=ttl, exp=GEN.T)
    assert _judge(world, both) == ("cannot_tell", "status_list_stale")
    assert _judge(world, world.status_token(ttl=None, exp=None)) == ("cannot_tell", "status_list_window_absent")
    # A holder-chosen evidence time is not an input: the reader takes only the relying party's integer instant,
    # and an old list cannot be revived by moving T back into its window unless the relying party does so.
    old = world.status_token(iat=GEN.T - 10 * ttl, ttl=ttl)
    assert _judge(world, old) == ("cannot_tell", "status_list_stale")
    for at in (float(GEN.T), str(GEN.T), True, None, -1):
        assert _judge(world, good, at=at) == ("cannot_tell", "evidence_time_unavailable"), at
    # Malformed time members of a signed list are refused.
    for bad in ({"iat": float(iat)}, {"iat": None}, {"ttl": 0}, {"ttl": 3600.5}, {"ttl": True}, {"exp": "x"}):
        token = world.status_token(**{"iat": iat, "ttl": ttl, **bad})
        assert _judge(world, token)[0] == "refused", bad
    # Every value other than 0 never reads valid: 1 and 2 refused, 3 to 255 cannot tell.
    for value in range(1, 256):
        token = world.status_token({GEN.IDX: value}, bits=8)
        state, reason = _judge(world, token)
        expected = {1: ("refused", "status_invalid"), 2: ("refused", "status_suspended")}.get(
            value, ("cannot_tell", "status_unknown_value"))
        assert (state, reason) == expected, value
    # Foreign: another key, another type, another subject, an unsigned list, absent or unreadable bytes.
    foreign = {
        "stranger's key": world.status_token(key=world.stranger),
        "credential typ": world.status_token(typ="dc+sd-jwt"),
        "media type spelling": world.status_token(typ="application/statuslist+jwt"),
        "upper case typ": world.status_token(typ="StatusList+JWT"),
        "other uri": world.status_token(sub=GEN.URI + "/"),
        "uri case variant": world.status_token(sub=GEN.URI.upper()),
        "unsigned": good.rsplit(".", 1)[0] + ".",
        "garbage": "not a jwt",
        "trailing newline": good + "\n",
    }
    for label, token in foreign.items():
        assert _judge(world, token)[0] == "cannot_tell", label
    assert _judge(world, None) == ("cannot_tell", "status_list_unavailable")
    # Malformed lists signed by the issuer are refused: broken, truncated or trailing ZLIB, raw DEFLATE, a
    # non-canonical lst, an out-of-range index.
    stream = zlib.compress(bytes(16), 9)
    deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    raw_deflate = deflate.compress(bytes(16)) + deflate.flush()
    for label, lst in {"broken": GEN.b64(b"\x78\xda\xff\xff"), "truncated": GEN.b64(stream[:-3]),
                       "trailing bytes": GEN.b64(stream + b"\x00"), "raw deflate": GEN.b64(raw_deflate),
                       "padded": GEN.b64(stream) + "=" * (-len(GEN.b64(stream)) % 4 or 4),
                       "empty": ""}.items():
        assert _judge(world, world.status_token(lst=lst)) == ("refused", "status_list_malformed"), label
    assert _judge(world, good, idx=64) == ("refused", "status_index_out_of_range")
