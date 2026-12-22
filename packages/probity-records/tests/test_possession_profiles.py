"""The binding profile in the possession record: what a verifier admits, what the record names, and the label it prints."""

from __future__ import annotations

import base64
import importlib.util
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from hypothesis import example, given, settings
from hypothesis import strategies as st
from probity_records.authority import Trust, _iat_problem
from probity_records.clock import FixedClock, from_datetime
from probity_records.core import JsonRefused, admitted_loads
from probity_records.grants import verify_grant_allow
from probity_records.journal import Journal, verify_journal
from probity_records.possession import (
    ARGUMENTS_BOUND,
    BINDING_LABELS,
    BINDING_PROFILES,
    admit_window,
    check_dpop,
    check_message_signature,
    cnf_for_jwk,
    duplicate_proofs,
    possession_label,
    possession_record,
    possession_record_problem,
    public_jwk,
    sign_dpop,
    sign_message_signature,
)
from probity_records.records import TOOL_CALL_RECORD, tool_call_predicate
from probity_records.verified_identities_vectors import judge, replica_nonce

VECTORS = Path(__file__).resolve().parents[1] / "vectors" / "shared" / "verified_identities.json"
ROWS = {r["id"]: r for r in json.loads(VECTORS.read_text())}
JKT = "d8Me3uJ82jhdsCstWyVMr3_I2ueeTYG5agM1-2r1_bY"
DPOP = {"binding": "dpop-content-digest", "checked": 1, "freshness": "clock", "iat": 1, "jkt": JKT, "jti": "j-1", "method": "dpop"}


def test_plain_dpop_is_admitted_only_when_the_caller_admits_it_and_labelled_arguments_not_bound() -> None:
    assert ROWS["VP2"]["expected"] == {"refused": "dpop_content_unbound"} == judge(ROWS["VP2"])
    proof = ROWS["VP1"]["expected"]["proof"]
    assert proof["binding"] == "dpop" and proof["freshness"] == "clock"
    record = {k: proof[k] for k in ("binding", "checked", "freshness", "iat", "jkt", "jti", "method")}
    assert possession_label(record) == "holder-bound, arguments not bound; no freshness challenge"
    assert "dpop" not in ARGUMENTS_BOUND
    assert ROWS["VP3"]["expected"] == {"refused": "possession_binding_not_admitted"}
    assert ROWS["VP4"]["expected"] == {"refused": "possession_binding_not_admitted"}


def test_a_record_names_binding_and_freshness_and_a_mismatched_pair_is_refused() -> None:
    cnf = {"jkt": JKT}
    assert possession_record_problem(DPOP, cnf) is None
    assert possession_record_problem({**DPOP, "binding": "mtls"}, cnf) == "possession_binding_invalid"
    assert possession_record_problem({**DPOP, "binding": "bearer"}, cnf) == "possession_binding_invalid"
    assert possession_record_problem({**DPOP, "binding": ["dpop"]}, cnf) == "possession_binding_invalid"
    assert possession_record_problem({**DPOP, "freshness": "soon"}, cnf) == "possession_record_malformed"
    without = {k: v for k, v in DPOP.items() if k != "freshness"}
    assert possession_record_problem(without, cnf) == "possession_record_malformed"
    httpsig = {**DPOP, "binding": "httpsig-content-digest", "method": "httpsig"}
    assert possession_record_problem(httpsig, cnf) is None
    with pytest.raises(JsonRefused):  # the loader refuses 2**53 itself: outside the I-JSON profile
        admitted_loads(json.dumps({**DPOP, "checked": 0}).replace('"checked": 0', f'"checked": {2**53}'))
    for spelling in ("1.0", "1e3", '"1"', "true", "null"):
        read = admitted_loads(json.dumps({**DPOP, "checked": 0}).replace('"checked": 0', f'"checked": {spelling}'))
        assert possession_record_problem(read, cnf) == "possession_record_malformed", spelling
        assert possession_record_problem({**read, "binding": "httpsig-content-digest", "method": "httpsig"}, cnf) == \
            "possession_record_malformed", spelling
    assert possession_record_problem({k: v for k, v in DPOP.items() if k != "checked"}, cnf) == \
        "possession_record_malformed"
    assert possession_record_problem({k: v for k, v in httpsig.items() if k != "checked"}, cnf) == \
        "possession_record_malformed"
    bare = {k: v for k, v in httpsig.items() if k not in ("binding", "freshness", "checked")}
    assert possession_record_problem(bare, cnf) == "possession_record_malformed"
    mtls = {"binding": "mtls", "method": "mtls", "x5t#S256": "A" * 43}
    assert possession_record_problem(mtls, {"x5t#S256": "A" * 43}) is None
    assert possession_record_problem({**mtls, "freshness": "clock"}, {"x5t#S256": "A" * 43}) == \
        "possession_record_malformed"


def test_a_record_before_0_17_reads_binding_not_recorded() -> None:
    old = {k: v for k, v in DPOP.items() if k not in ("binding", "checked", "freshness")}
    assert possession_record_problem(old, {"jkt": JKT}) is None
    assert possession_label(old) == "holder-bound, binding not recorded"
    assert possession_label({"method": "mtls", "x5t#S256": "A" * 43}) == "holder-bound, binding not recorded"
    with pytest.raises(ValueError):
        possession_label({"method": "httpsig", "iat": 1, "jkt": JKT, "jti": "j"})


def test_every_label_is_the_table_word_for_word() -> None:
    assert BINDING_LABELS == {
        "dpop-content-digest": "holder-bound, arguments bound (DPoP and the content digest claim)",
        "httpsig-content-digest": "holder-bound, arguments bound (RFC 9421 signature over content-digest, RFC 9530)",
        "mtls": "holder-bound, arguments bound to the TLS channel (mutual TLS, RFC 8705); not bound past the TLS "
                "terminator",
        "dpop": "holder-bound, arguments not bound",
        "bearer": "not holder-bound",
    }
    assert set(BINDING_PROFILES) == set(BINDING_LABELS)
    assert possession_label(None) == "not holder-bound"
    assert possession_label({**DPOP, "freshness": "server-nonce"}) == (
        "holder-bound, arguments bound (DPoP and the content digest claim); fresh by server nonce, at most 15 s")
    assert possession_label({"binding": "mtls", "method": "mtls", "x5t#S256": "A" * 43}) == BINDING_LABELS["mtls"]


@pytest.mark.parametrize(("vid", "code"), [("VP5", "httpsig_content_mismatch"), ("VP6", "dpop_content_mismatch"),
                                          ("VP7", "mtls_certificate_not_confirmed")])
def test_what_each_profile_refuses_when_an_intermediary_swaps_the_body(vid: str, code: str) -> None:
    row: dict[str, Any] = ROWS[vid]
    assert row["expected"] == {"refused": code} == judge(row)
    if vid == "VP7":  # a swap past a TLS terminator the deployment trusts is not visible to this library: say so
        assert "outside what any reader of the request can see" in row["description"]
        assert "not bound past the TLS terminator" in BINDING_LABELS["mtls"]


@pytest.mark.parametrize("life", ["15.0", "1.0", "15.5"])
def test_a_nonce_life_written_as_a_float_is_refused(life: str) -> None:
    """A vector's ``verifier.nonce.lifeS`` is an int; 15.0 is refused here and by the TypeScript ``vectorNonce``."""
    key = base64.b64encode(bytes([7]) * 32).decode()
    text = '{"nonce": {"keysB64": ["%s"], "server": "gw", "replica": "gw-a", "lifeS": %s}}'
    nonce = replica_nonce(json.loads(text % (key, "15")))
    assert nonce is not None and nonce.life_s == 15
    with pytest.raises(ValueError, match="a nonce lives 1 to 15 s"):
        replica_nonce(json.loads(text % (key, life)))


GRANTS = Path(__file__).resolve().parents[1] / "vectors" / "shared" / "grants.json"


def _possession_records(journal: list[str]) -> dict[str, Any]:
    """Each authorize line's possession record, by line number from 1, read from the signed lines alone."""
    found: dict[str, Any] = {}
    for n, line in enumerate(journal, 1):
        pred = json.loads(base64.b64decode(json.loads(line)["payload"]))["predicate"]
        authority = pred.get("authority")
        if pred.get("phase") == "authorize" and isinstance(authority, dict) and "possession" in authority:
            found[str(n)] = authority["possession"]
    return found


def test_every_record_row_prints_its_label_word_for_word() -> None:
    """A second reader derives the printed label of each record-level row from the record alone (design section 4);
    a record no reader admits has no label. The record rows are GV31 to GV54 of grants.json, GV43 removed."""
    rows = json.loads(GRANTS.read_text())
    assert {f"GV{n}" for n in range(31, 55)} - {"GV43"} <= {r["id"] for r in rows}  # GV43 was folded into GV46
    for row in rows:
        records = _possession_records(row["journal"])
        assert sorted(row["possessionLabels"]) == sorted(records), row["id"]
        for n, record in records.items():
            try:
                label: str | None = possession_label(record)
            except ValueError:
                label = None
            assert row["possessionLabels"][n] == label, (row["id"], n)
    by_id = {r["id"]: r for r in rows}
    for vid in ("GV50", "GV51"):
        assert by_id[vid]["expected"]["failures"][0] == "line_1:possession_binding_invalid"
    assert by_id["GV52"]["expected"]["failures"][0] == "line_1:possession_record_malformed"


_HOLDER = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_JWK = public_jwk(_HOLDER)
_CNF = cnf_for_jwk(_JWK)
_URL, _BODY = "https://gw.example.com/mcp/refund", b'{"amount_cents":100}'
_T0 = 1_795_435_200  # 2026-11-23T12:00:00Z
_LAST_US = 253_402_300_799_999_999  # 9999-12-31T23:59:59.999999Z, the last instant of the timestamp grammar
_SKEWS = (0, 1, 5, 120, 3600, 2**53 - 1)
_JTI = {"dpop": "j-prop-0001", "httpsig": "pop-prop-0001"}


def _iso(us: int) -> str:
    sec, frac = divmod(us, 1_000_000)
    return datetime.fromtimestamp(sec, UTC).replace(microsecond=frac).isoformat()


def _online(method: str, iat: int, now: int, skew: int) -> Any:
    """The online check of a freshly signed proof whose own time is ``iat``, run at a microsecond inside second ``now``."""
    at = _iso(now * 1_000_000 + 123_456)
    if method == "dpop":
        proof = sign_dpop(_HOLDER, "POST", _URL, iat=iat, jti=_JTI["dpop"], content=_BODY)
        return check_dpop(proof, "POST", _URL, at, expected_jkt=_CNF["jkt"], access_token=None, content=_BODY,
                          skew=skew)[0]
    fields = sign_message_signature(_HOLDER, method="POST", target_uri=_URL, body=_BODY, authorization="Bearer t",
                                    created=iat, ttl_seconds=15, nonce=_JTI["httpsig"])
    return check_message_signature(list(fields.items()), method="POST", target_uri=_URL, body=_BODY, cnf=_CNF, jwk=_JWK,
                                   at=at)[0]


def _spend(n: int, record: dict[str, Any], at_us: int, permit: str) -> tuple[int, dict[str, Any]]:
    return n, {"predicate": {"phase": "authorize", "at": _iso(at_us), "permitId": permit,
                             "authority": {"possession": record}}}


@settings(max_examples=150, deadline=None)
@given(method=st.sampled_from(["dpop", "httpsig"]), iat=st.integers(_T0 - 10**6, _T0 + 10**6),
       ahead=st.integers(-7200, 7200), skew=st.sampled_from(_SKEWS), apart=st.integers(1, 10**6),
       ats=st.lists(st.integers(0, _LAST_US), min_size=3, max_size=3), swap=st.booleans())
@example(method="httpsig", iat=_T0, ahead=-6, skew=120, apart=20, ats=[0, _T0 * 10**6, _LAST_US], swap=False)
@example(method="httpsig", iat=_T0, ahead=-5, skew=0, apart=19, ats=[(_T0 + 3600) * 10**6, 0, 1], swap=True)
@example(method="httpsig", iat=_T0, ahead=14, skew=2**53 - 1, apart=24, ats=[(_T0 + 21) * 10**6, 0, 0], swap=False)
@example(method="httpsig", iat=_T0, ahead=15, skew=120, apart=25, ats=[_T0 * 10**6, 0, 0], swap=True)
@example(method="dpop", iat=_T0, ahead=120, skew=120, apart=250, ats=[(_T0 + 600) * 10**6, 0, _LAST_US], swap=False)
@example(method="dpop", iat=_T0, ahead=-121, skew=120, apart=251, ats=[(_T0 - 3600) * 10**6, 1, 2], swap=True)
@example(method="dpop", iat=_T0, ahead=7200, skew=2**53 - 1, apart=10**6, ats=[(_T0 + 7200) * 10**6, 0, 0], swap=False)
@example(method="dpop", iat=_T0, ahead=0, skew=0, apart=1, ats=[(_T0 - 30) * 10**6, (_T0 + 121) * 10**6, 0], swap=False)
def test_possession_time_is_read_from_the_check_never_the_journal(method: str, iat: int, ahead: int, skew: int,
                                                                  apart: int, ats: list[int], swap: bool) -> None:
    """Rules 3 and 4 of the one-clock rule, as invariants I1 to I6, over signed proofs and the real online checks: an
    offline reader judges a proof only against ``checked`` (the second the online check read) and the replay memory
    reads no clock, so the journal's ``at`` (held, ahead or stepped back: any valid timestamp) moves no verdict.
    Permits are strings (a non-string permit is compared by value here and by identity in TypeScript)."""
    now = iat + ahead
    proof = _online(method, iat, now, skew)
    lo, hi = admit_window(method, iat, skew)
    # I3: the window is the literal online bound, and the online check admits exactly inside it.
    want = (iat - 5 <= now <= iat + 14) if method == "httpsig" else (iat - skew <= now <= iat + skew)
    assert (lo <= now <= hi) == want == (proof is not None)
    binding = f"{method}-content-digest"
    record = possession_record(proof) if proof is not None else {
        "binding": binding, "checked": now, "freshness": "clock", "iat": iat, "jkt": _CNF["jkt"], "jti": _JTI[method],
        "method": method}
    assert record["checked"] == now and possession_record_problem(record, _CNF) is None
    # I1 and I2: an admitted record gets no finding at any journal time, a refused one is refused at every time.
    for at in ats:
        assert _iat_problem(record, _iso(at), skew) == (None if want else "possession_iat_outside_skew")
    # I4: the same proof under a second permit is one replay on the later line, whatever its at or checked, with a
    # record of another iat between; that record is itself a replay only where its seconds meet the first spend's.
    other = {**record, "iat": iat + apart, "checked": iat + apart}
    olo, ohi = admit_window(method, iat + apart, skew)
    meets = olo <= hi + 5 and lo <= ohi + 5
    first, last = ("p2", "p1") if swap else ("p1", "p2")
    lines = [_spend(1, record, ats[0], first), _spend(2, other, ats[1], "p3"),
             _spend(3, {**record, "checked": now + 9}, ats[2], last)]
    replayed = f"{method}_proof_replayed:1"
    assert duplicate_proofs(lines, skew=skew) == ([(2, replayed)] if meets else []) + [(3, replayed)]
    # I5: one permit, any number of times, is one spend.
    assert duplicate_proofs([_spend(n, record, at, "p1") for n, at in enumerate(ats, 1)], skew=skew) == []
    # I6: permuting every at and every checked among the lines changes nothing.
    stamps = [r["predicate"]["authority"]["possession"]["checked"] for _, r in lines]
    permuted = [_spend(n, {**body["predicate"]["authority"]["possession"], "checked": stamps[-n]}, ats[-n],
                       body["predicate"]["permitId"]) for n, body in lines]
    assert duplicate_proofs(permuted, skew=skew) == duplicate_proofs(lines, skew=skew)


_GEN_SPEC = importlib.util.spec_from_file_location(
    "gen_shared_vectors_m1b", Path(__file__).resolve().parents[1] / "scripts" / "gen_shared_vectors.py")
assert _GEN_SPEC is not None and _GEN_SPEC.loader is not None
_gsv = importlib.util.module_from_spec(_GEN_SPEC)
_GEN_SPEC.loader.exec_module(_gsv)
_SEC_NS = 1_000_000_000


def _record(method: str, iat: int, checked: int) -> dict[str, Any]:
    return {"binding": f"{method}-content-digest", "checked": checked, "freshness": "clock", "iat": iat,
            "jkt": _CNF["jkt"], "jti": _JTI[method], "method": method}


def test_one_instant_in_every_offset_spelling_gives_one_verdict() -> None:
    """One instant written with Z or any numeric offset is one ``at``: the legacy DPoP rule reads it as one time (a
    proof made more than the skew after it is refused), and a profile-named record ignores it."""
    legacy = {"iat": _T0, "jkt": _CNF["jkt"], "jti": "j-1", "method": "dpop"}
    profile = _record("httpsig", _T0, _T0)
    for apart, want in ((120, None), (121, "possession_iat_outside_skew")):
        moment = datetime.fromtimestamp(_T0 - apart, UTC)
        spellings = [moment.isoformat().replace("+00:00", "Z"), moment.isoformat()]
        spellings += [moment.astimezone(datetime.strptime(o, "%z").tzinfo).isoformat() for o in ("+0530", "-0800")]
        assert {_iat_problem(legacy, s, 120) for s in spellings} == {want}
        assert {_iat_problem(profile, s, 120) for s in spellings} == {None}


def test_a_replay_is_found_in_either_order_with_other_spends_between() -> None:
    """The memory keeps every spend of a key: p1 at iat 0, p2 at iat 100, then p3 at iat 0 is a replay of line 1 (a
    single anchor would have compared it with line 2 only); p1, p2, p1 is a replay then a retry; p1, p2, p3 names line 1
    twice. Journal order alone decides which line is later."""
    a, b = _record("httpsig", _T0, _T0), _record("httpsig", _T0 + 100, _T0 + 100)
    assert duplicate_proofs([_spend(1, a, 0, "p1"), _spend(2, b, 0, "p2"), _spend(3, a, 0, "p3")]) == [
        (3, "httpsig_proof_replayed:1")]
    assert duplicate_proofs([_spend(1, a, 0, "p1"), _spend(2, a, 0, "p2"), _spend(3, a, 0, "p1")]) == [
        (2, "httpsig_proof_replayed:1")]
    assert duplicate_proofs([_spend(1, a, 9, "p1"), _spend(2, a, 0, "p2"), _spend(3, a, 5, "p3")]) == [
        (2, "httpsig_proof_replayed:1"), (3, "httpsig_proof_replayed:1")]
    assert duplicate_proofs([_spend(1, a, 0, "p2"), _spend(2, a, 0, "p1")]) == [(2, "httpsig_proof_replayed:1")]


@pytest.mark.parametrize("skew", _SKEWS)
def test_the_window_is_the_online_bound_at_every_edge_and_skew(skew: int) -> None:
    """I3: an httpsig record passes iff created - 5 <= checked <= created + 14 whatever the skew; a DPoP record iff
    iat - skew <= checked <= iat + skew; one past each edge is refused. The record's ``at`` is never read."""
    for d, ok in ((-6, False), (-5, True), (14, True), (15, False)):
        got = _iat_problem(_record("httpsig", _T0, _T0 + d), "1970-01-01T00:00:00Z", skew)
        assert got == (None if ok else "possession_iat_outside_skew"), (skew, d)
    for d, ok in ((-skew - 1, False), (-skew, True), (skew, True), (skew + 1, False)):
        got = _iat_problem(_record("dpop", _T0, _T0 + d), "1970-01-01T00:00:00Z", skew)
        assert got == (None if ok else "possession_iat_outside_skew"), (skew, d)


def _append_call(j: Journal, n: int, args: dict[str, Any], possession: dict[str, Any]) -> None:
    grants = _gsv.chain()
    pid = _gsv.permit_id("p", f"c{n}", _gsv.args_sha256(args))
    common = {"run_id": "r1", "tool_call_id": f"c{n}", "tool": "refund", "args_sha256_hex": _gsv.args_sha256(args),
              "permit_id": pid}
    digest = verify_grant_allow(grants, "refund", args, _gsv.AT, {_gsv.ROOT.key_id}, ctx=_gsv.CTX)["grantDigest"]
    j.append(TOOL_CALL_RECORD, f"tool-call:c{n}", _gsv.args_sha256(args),
             tool_call_predicate(phase="authorize", decision="allow", reason=_gsv.GRANT_ALLOW,
                                 authority=_gsv.evidence_with(grants, args, _gsv.CTX, possession), grant_digest=digest,
                                 **common))
    j.append(TOOL_CALL_RECORD, f"tool-call:c{n}", _gsv.args_sha256(args),
             tool_call_predicate(phase="intent", grant_digest=digest, **common))


@pytest.mark.parametrize("method", ["httpsig", "dpop"])
@pytest.mark.parametrize("move", ["hold-21s", "hold-1h", "writer-ahead-121s", "step-back-30s"])
def test_a_held_ahead_or_stepped_back_journal_moves_no_possession_verdict(tmp_path: Path, method: str,
                                                                         move: str) -> None:
    """The journal-write-hold family through real Journal writers: a write held past the check, a second writer whose
    clock runs ahead (``Journal._stamp`` holds ``at`` at the file's latest line) and a wall-clock step back all move the
    honest record's ``at``, never its verdict, in both proof kinds; the record was checked at RECORDED_AT."""
    start = from_datetime(_gsv.RECORDED_AT)
    usd = {"amount_cents": 3500, "currency": "USD", "note": "ticket-9"}
    eur = {"amount_cents": 2000, "currency": "EUR", "note": None}
    honest = _gsv.httpsig_use("pop-hold-0001") if method == "httpsig" else {
        **_gsv.dpop_use("dpop-hold"), "binding": "dpop-content-digest", "checked": _gsv.CHECKED, "freshness": "clock"}
    if move.startswith("hold"):
        clock = FixedClock(start)
        j = Journal(tmp_path, _gsv.GATE, clock=clock)
        _append_call(j, 0, usd, _gsv.dpop_use("other-call"))
        clock.advance((21 if move == "hold-21s" else 3600) * _SEC_NS)
        _append_call(j, 1, eur, honest)
    elif move == "writer-ahead-121s":
        _append_call(Journal(tmp_path, _gsv.GATE, clock=FixedClock(start + 121 * _SEC_NS)), 0, usd,
                     {**_gsv.dpop_use("other-call"), "iat": _gsv.CHECKED + 121})
        j = Journal(tmp_path, _gsv.GATE, clock=FixedClock(start))
        _append_call(j, 1, eur, honest)
    else:
        clock = FixedClock(start + 30 * _SEC_NS)
        j = Journal(tmp_path, _gsv.GATE, clock=clock)
        _append_call(j, 0, usd, {**_gsv.dpop_use("other-call"), "iat": _gsv.CHECKED + 30})
        clock.step_wall(-30 * _SEC_NS)
        _append_call(j, 1, eur, honest)
    trust = Trust(grant_root_key_ids=frozenset({_gsv.ROOT.key_id}), waive_revocation=True)
    report = verify_journal(tmp_path, [_gsv.GATE.public_pem()], j.checkpoint(), trust=trust)
    preds = [json.loads(base64.b64decode(json.loads(t)["payload"]))["predicate"]
             for t in j.path.read_text().splitlines() if t.strip()]
    assert preds[2]["at"] > _gsv.RECORDED_AT.isoformat().replace("+00:00", "Z")  # the honest line's at was moved
    assert [f for f in report["failures"] if "possession" in f or "proof" in f] == [], report["failures"]


def test_every_profile_record_of_the_shared_vectors_carries_its_check_time() -> None:
    """Census of grants.json: every DPoP or pop record that names its profile carries an exact integer ``checked`` and
    no legacy record does; GV43 is gone; GV45 and GV49 (an honest record held 60 s and 600 s) carry no possession
    finding."""
    rows = {r["id"]: r for r in json.loads(GRANTS.read_text())}
    assert "GV43" not in rows
    profiled = 0
    for row in rows.values():
        for record in _possession_records(row["journal"]).values():
            if isinstance(record, dict) and record.get("method") in ("dpop", "httpsig"):
                if "binding" in record:
                    profiled += 1
                    assert isinstance(record.get("checked"), int), row["id"]
                elif record["method"] == "dpop":  # the earlier DPoP form (GV40 is an httpsig record missing binding)
                    assert "checked" not in record, row["id"]
    assert profiled >= 17
    for vid in ("GV45", "GV49"):
        assert not [f for f in rows[vid]["expected"]["failures"] if "possession" in f or "proof" in f], vid
