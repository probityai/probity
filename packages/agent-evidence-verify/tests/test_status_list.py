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
    kw.setdefault("issuer", GEN.ISS)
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
    _head, body, _ = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    claims["status_list"]["bits"] = bits
    return GEN.jws({"alg": world.issuer.alg, "typ": "statuslist+jwt"}, claims, world.issuer)


def test_a_stale_malformed_out_of_range_or_foreign_status_list_a_status_other_than_0_or_a_holder_chosen_evidence_time_never_reads_valid() -> None:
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


def test_a_pinned_list_whose_iss_names_another_issuer_or_whose_nbf_is_after_the_evidence_time_never_reads_valid() -> None:
    import inspect

    from agent_evidence_verify import status_list
    # The pinned issuer is a required keyword: no caller can judge a list without naming whose list it must be.
    param = inspect.signature(status_list.judge).parameters.get("issuer")
    assert param is not None and param.kind is inspect.Parameter.KEYWORD_ONLY
    assert param.default is inspect.Parameter.empty
    world = GEN.World()
    held = {"slot 0": {}, "slot 1": {GEN.IDX: 1}, "slot 2": {GEN.IDX: 2}, "slot 3": {GEN.IDX: 3}}
    # A list naming another issuer is not this issuer's list, whatever its slot holds.
    others = {"another issuer": "https://other.example", "a trailing slash": GEN.ISS + "/",
              "upper case": GEN.ISS.upper(), "a trailing space": GEN.ISS + " ", "empty": "", "null": None,
              "a number": 1, "a list": [GEN.ISS], "an object": {"iss": GEN.ISS}}
    for label, iss in others.items():
        for slot, statuses in held.items():
            token = world.status_token(statuses, over={"iss": iss})
            assert _judge(world, token) == ("cannot_tell", "status_list_issuer"), (label, slot)
    # The pinned issuer's own iss, or none at all, reads as the slot says.
    assert _judge(world, world.status_token(over={"iss": GEN.ISS})) == ("valid", "status_valid")
    assert _judge(world, world.status_token({GEN.IDX: 1}, over={"iss": GEN.ISS})) == ("refused", "status_invalid")
    assert _judge(world, world.status_token()) == ("valid", "status_valid")
    # The same list judged under another pinned issuer is not that issuer's list.
    assert _judge(world, world.status_token(over={"iss": GEN.ISS}), issuer="https://other.example") == (
        "cannot_tell", "status_list_issuer")
    # nbf after T: the list does not yet speak, whatever it holds; at nbf it does.
    for nbf in (GEN.T + 1, GEN.T + 3600, 2**53 - 1):
        for slot, statuses in held.items():
            token = world.status_token(statuses, over={"nbf": nbf})
            assert _judge(world, token) == ("cannot_tell", "status_list_stale"), (nbf, slot)
    at_nbf = world.status_token(over={"nbf": GEN.T})
    assert _judge(world, at_nbf) == ("valid", "status_valid")
    assert _judge(world, at_nbf, at=GEN.T - 1) == ("cannot_tell", "status_list_stale")
    assert _judge(world, world.status_token(over={"nbf": GEN.T - 3600}))[0] == "valid"
    # An nbf that is not whole seconds is a malformed list the issuer signed: refused, never absent.
    for nbf in (float(GEN.T), GEN.T - 0.5, str(GEN.T), True, None, -1, [GEN.T]):
        assert _judge(world, world.status_token(over={"nbf": nbf})) == ("refused", "status_list_malformed"), nbf


def test_a_list_the_pinned_issuer_did_not_sign_for_this_uri_reads_cannot_tell_whatever_it_holds_and_only_a_malformed_list_it_signed_for_this_uri_is_refused() -> None:
    world = GEN.World()
    bound = 4096
    bodies: dict[str, dict[str, Any]] = {
        "slot 0": {}, "slot 1": {"statuses": {GEN.IDX: 1}}, "slot 2": {"statuses": {GEN.IDX: 2}},
        "slot 3": {"statuses": {GEN.IDX: 3}}, "bits 3": {"bits": 3}, "a broken lst": {"lst": GEN.b64(b"\x78\xda\xff")},
        "ttl 0": {"ttl": 0}, "a fractional iat": {"iat": GEN.T - 60.5}, "an index past the list": {"size": 2},
        "over the size bound": {"raw": bytes(bound + 1), "bits": 8}, "stale": {"iat": GEN.T - 7200},
        "no window": {"ttl": None}}
    issuer, stranger = world.issuer, world.stranger
    substitutions: dict[str, tuple[dict[str, Any], str]] = {
        "another key": ({"key": stranger}, "status_list_signature"),
        "a key the header names": ({"key": stranger, "header": {"alg": stranger.alg, "typ": "statuslist+jwt",
                                                                "jwk": stranger.jwk}}, "status_list_signature"),
        "the pinned key named in the header, another key signing": (
            {"key": stranger, "header": {"alg": stranger.alg, "typ": "statuslist+jwt", "jwk": issuer.jwk}},
            "status_list_signature"),
        "typ application/statuslist+jwt": ({"typ": "application/statuslist+jwt"}, "status_list_typ"),
        "typ StatusList+JWT": ({"typ": "StatusList+JWT"}, "status_list_typ"),
        "typ statuslist+JWT": ({"typ": "statuslist+JWT"}, "status_list_typ"),
        "typ with a trailing space": ({"typ": "statuslist+jwt "}, "status_list_typ"),
        "typ JWT": ({"typ": "JWT"}, "status_list_typ"),
        "the credential's typ": ({"typ": "dc+sd-jwt"}, "status_list_typ"),
        "no typ": ({"header": {"alg": issuer.alg}}, "status_list_typ"),
        "a null typ": ({"header": {"alg": issuer.alg, "typ": None}}, "status_list_typ"),
        "another uri": ({"sub": GEN.URI.replace("/1", "/2")}, "status_list_subject"),
        "a uri with a trailing slash": ({"sub": GEN.URI + "/"}, "status_list_subject"),
        "an upper-case uri": ({"sub": GEN.URI.upper()}, "status_list_subject"),
        "a percent-encoded uri": ({"sub": GEN.URI.replace("lists", "%6Cists")}, "status_list_subject"),
        "no sub": ({"drop": ("sub",)}, "status_list_subject"),
        "a null sub": ({"over": {"sub": None}}, "status_list_subject"),
    }

    def cannot_tell(subs: dict[str, tuple[dict[str, Any], str]]) -> None:
        for label, (swap, reason) in subs.items():
            for body_label, body in bodies.items():
                token = world.status_token(**{**body, **swap})
                assert _judge(world, token, max_bytes=bound) == ("cannot_tell", reason), (label, body_label)

    cannot_tell(substitutions)
    # The pinned issuer's own list for this uri: a malformed one is refused, and only slot 0 reads valid.
    stream = zlib.compress(bytes(16), 9)
    signed: dict[str, tuple[dict[str, Any], tuple[str, str]]] = {
        "slot 0": ({}, ("valid", "status_valid")),
        "slot 1": ({"statuses": {GEN.IDX: 1}}, ("refused", "status_invalid")),
        "slot 2": ({"statuses": {GEN.IDX: 2}}, ("refused", "status_suspended")),
        "slot 3": ({"statuses": {GEN.IDX: 3}}, ("cannot_tell", "status_unknown_value")),
        "bits 3": ({"bits": 3}, ("refused", "status_list_malformed")),
        "a broken lst": ({"lst": GEN.b64(b"\x78\xda\xff")}, ("refused", "status_list_malformed")),
        "bytes after the stream": ({"lst": GEN.b64(stream + b"\x00")}, ("refused", "status_list_malformed")),
        "ttl 0": ({"ttl": 0}, ("refused", "status_list_malformed")),
        "a fractional iat": ({"iat": GEN.T - 60.5}, ("refused", "status_list_malformed")),
        "a string exp": ({"exp": str(GEN.T + 60)}, ("refused", "status_list_malformed")),
        "an index past the list": ({"size": 2}, ("refused", "status_index_out_of_range")),
        "over the size bound": ({"raw": bytes(bound + 1), "bits": 8}, ("refused", "status_list_too_large")),
    }
    for label, (body, expected) in signed.items():
        assert _judge(world, world.status_token(**body), max_bytes=bound) == expected, label
    # A list naming another issuer is not this issuer's list either; a present null time member is malformed.
    cannot_tell({"an iss naming another issuer": ({"over": {"iss": "https://other.example"}}, "status_list_issuer"),
                 "an iss with a trailing slash": ({"over": {"iss": GEN.ISS + "/"}}, "status_list_issuer")})
    for member in ("ttl", "exp", "nbf"):
        assert _judge(world, world.status_token(over={member: None})) == ("refused", "status_list_malformed"), member
    assert _judge(world, world.status_token(over={"nbf": GEN.T - 0.5})) == ("refused", "status_list_malformed")


def _sized_list(world: Any, lst: str, length: int, extra: int = 0) -> str:
    """A list for GEN.URI signed by the pinned key, bits 1, padded by one filler claim to exactly ``length``
    characters (a header member when the base64url length needs it), then ``extra`` filler characters more."""
    signature = len(GEN.b64(world.issuer.sign(b"length")))
    for pad in range(3):
        header = {"alg": world.issuer.alg, "typ": "statuslist+jwt", **({"pad": "h" * pad} if pad else {})}
        room = length - len(GEN.b64(GEN.compact(header))) - 2 - signature
        if room % 4 == 1:
            continue  # no byte count has a base64url text of this length
        size = 3 * (room // 4) + {0: 0, 2: 1, 3: 2}[room % 4]
        claims: dict[str, Any] = {"sub": GEN.URI, "iat": GEN.T - 60, "ttl": 3600,
                                  "status_list": {"bits": 1, "lst": lst}, "filler": ""}
        claims["filler"] = "f" * (size - len(GEN.compact(claims)) + extra)
        return GEN.jws(header, claims, world.issuer)
    raise AssertionError("no header pad reaches the length")


def test_a_list_token_at_the_16_mib_bound_is_read_and_one_byte_more_reads_cannot_tell_before_any_parse(
        tmp_path: Path, monkeypatch: Any) -> None:
    import hashlib

    from agent_evidence_verify import CaseError, common, sd_jwt, status_list
    from agent_evidence_verify.core import adjudicate
    world = GEN.World()
    bound = 1 << 24
    # (a) An incompressible list (fixed-seed bytes, the referenced slot's byte zeroed) padded to exactly the bound.
    raw = bytearray(hashlib.shake_256(b"agent credential status list token bound").digest(1 << 23))
    raw[GEN.IDX // 8] = 0
    lst = GEN.b64(zlib.compress(bytes(raw), 9))
    at_bound = _sized_list(world, lst, bound)
    assert len(at_bound) == bound
    assert _judge(world, at_bound) == ("valid", "status_valid")
    body = at_bound.split(".")[1]
    assert len(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))) > sd_jwt.MAX_PRESENTATION_BYTES
    # (b) The same list signed again with one filler character more is over the bound and never parsed.
    one_over = _sized_list(world, lst, bound, extra=1)
    assert len(one_over) > bound and one_over.split(".")[0] == at_bound.split(".")[0]

    def never(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a token over the bound reached the JWS parser")

    with monkeypatch.context() as patch:
        patch.setattr(status_list, "parse_jws", never)
        assert _judge(world, one_over) == ("cannot_tell", "status_list_unreadable")
    # (c) The token bound and the decompressed bound both equal the package's artifact bound.
    assert status_list.MAX_TOKEN_BYTES == 1 << 24 == common.MAX_ARTIFACT_BYTES
    assert status_list.MAX_LIST_BYTES == 1 << 24
    # (d) The presentation keeps its own bound.
    try:
        sd_jwt.parse("a" * (sd_jwt.MAX_PRESENTATION_BYTES + 1))
    except sd_jwt.SdJwtError as exc:
        assert exc.code == "serialization_malformed"
    else:
        raise AssertionError("a presentation over its bound was parsed")
    # (e) Through the reader the artifact binding decides first: a pinned length over the bound is no verdict.
    directory = tmp_path / "over"
    case, policy = GEN.write_case(directory, "agent-credential", world.presentation(), world.status_token(),
                                  world.assessment())
    case["artifacts"]["status_list"]["length"] = common.MAX_ARTIFACT_BYTES + 1
    try:
        adjudicate(case, policy, directory)
    except CaseError as exc:
        assert "status_list.length" in str(exc), str(exc)
    else:
        raise AssertionError("a status list pinned over the artifact bound reached a verdict")
