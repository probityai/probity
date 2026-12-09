"""Break-it probes against the per-record authority check and the journal's revocation and no-raise rules.

Each test asserts the sound behaviour, so a red test is a break. They were written by a fresh verifier of the RA-1a
change (34 probes; 7 broke before the r2 repair: a waiver that is not a bool, a session key certified for another
hierarchy as a record signer in both readers, a journal line that is not UTF-8, a checkpoint whose key provenance is
not an object, and certificate order deciding a verdict), and are kept so each of them holds.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from probity_records import governance
from probity_records.authority import Trust, check_signed_record
from probity_records.authority_vectors import (
    AT,
    FRESH,
    GATE,
    GENESIS,
    GROOT,
    RLROOT,
    SESSION,
    TOOL,
    body_of,
    certificate,
    chain_of,
    entry,
    exception_parts,
    grant_predicate,
    judge,
    line,
    one_grant,
    revoking,
    shift,
    trust_doc,
    trust_from_doc,
)
from probity_records.core import _b64, sign_envelope
from probity_records.journal import JOURNAL_FILE, KEYS_FILE, _line_hash, verify_journal
from probity_records.revocation import RevocationError, RevocationState

PEMS = [GATE.public_pem()]
_WORK: list[Path] = []


@pytest.fixture(autouse=True)
def _clean_work_directories() -> Iterator[None]:
    yield
    while _WORK:
        shutil.rmtree(_WORK.pop(), ignore_errors=True)


def _workdir() -> Path:
    path = Path(tempfile.mkdtemp(prefix="ra1a-probe-"))
    _WORK.append(path)
    return path


def _fresh_trust(**kw: Any) -> Trust:
    return Trust(
        grant_root_key_ids=frozenset({GROOT.key_id}),
        revocations=RevocationState.from_lists(FRESH, [RLROOT.key_id], list_id="rl"),
        **kw,
    )


def _good_line(at: str = AT, signer: Any = GATE) -> str:
    return line(grant_predicate(one_grant(), at), at, signer)


def _signed_text(payload: bytes, signer: Any = GATE) -> str:
    return json.dumps(
        sign_envelope(signer, payload), sort_keys=True, separators=(",", ":")
    )


def _journal_lines(
    preds_at: list[tuple[dict[str, Any], str]], signer: Any = GATE
) -> list[str]:
    out, prev = [], GENESIS
    for seq, (pred, at) in enumerate(preds_at, 1):
        st = body_of(pred, at)
        st["predicate"]["seq"], st["predicate"]["prev"] = seq, prev
        text = _signed_text(
            json.dumps(st, sort_keys=True, separators=(",", ":")).encode(), signer
        )
        out.append(text)
        prev = _line_hash(text.encode())
    return out


def _verify(
    lines: list[str],
    trust: Trust | None,
    *,
    raw: bytes | None = None,
    keys: bytes | None = None,
) -> dict:
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(
        raw if raw is not None else "".join(x + "\n" for x in lines).encode()
    )
    if keys is not None:
        (d / KEYS_FILE).write_bytes(keys)
    return verify_journal(d, PEMS, trust=trust)


# ---- baseline ---------------------------------------------------------------------------------------------------


def test_p00_baseline_allow_under_a_current_chain() -> None:
    out = check_signed_record(_good_line(), PEMS, [], _fresh_trust())
    assert (out["decision"], out["revocation"], out["revocationHead"]["seq"]) == (
        "allow",
        "checked",
        2,
    ), out


# ---- missing waiver ---------------------------------------------------------------------------------------------


def test_p01_no_chain_no_waiver_is_never_allow() -> None:
    out = check_signed_record(
        _good_line(), PEMS, [], Trust(grant_root_key_ids=frozenset({GROOT.key_id}))
    )
    assert (out["decision"], out["reason"]) == (
        "not_established",
        "revocation_not_pinned",
    ), out


def test_p02_waiver_given_as_text_false_is_not_a_waiver() -> None:
    """The auditor's waiver is a bool; the text "false" (or any truthy non-bool) must never waive revocation."""
    try:
        t = Trust(
            grant_root_key_ids=frozenset({GROOT.key_id}), waive_revocation="false"
        )  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return
    out = check_signed_record(_good_line(), PEMS, [], t)
    assert out["decision"] != "allow_revocation_waived", (
        "text 'false' waived revocation",
        out,
    )


def test_p03_trust_document_waiver_text_false_is_not_a_waiver() -> None:
    """The vectors' trust-document reader (authority_vectors.trust_from_doc) coerces with bool()."""
    doc = trust_doc()
    doc["waiveRevocation"] = "false"
    try:
        out = judge(_good_line(), [], doc)
    except (TypeError, ValueError):
        return
    assert out["decision"] != "allow_revocation_waived", (
        "trust doc waiveRevocation 'false' waived",
        out,
    )


def test_p04_waive_and_pin_refused_also_through_replace() -> None:
    t = Trust(waive_revocation=True)
    try:
        dataclasses.replace(t, revocations=RevocationState(roots=frozenset(), list_id="rl"))
    except ValueError:
        return
    raise AssertionError("replace() built a trust that both pins and waives")


def test_p05_empty_pinned_chain_is_not_current() -> None:
    out = check_signed_record(
        _good_line(),
        PEMS,
        [],
        Trust(
            grant_root_key_ids=frozenset({GROOT.key_id}), revocations=RevocationState(roots=frozenset(), list_id="rl")
        ),
    )
    assert (out["decision"], out["reason"]) == (
        "not_established",
        "revocation_not_current",
    ), out


def test_p06_journal_with_no_trust_and_no_waiver_never_passes() -> None:
    lines = _journal_lines([(grant_predicate(one_grant(), AT), AT)])
    out = _verify(lines, None)
    assert out["verdict"] != "PASS" and out["revocation"] == "not_pinned", out[
        "verdict"
    ]
    out = _verify(lines, Trust(grant_root_key_ids=frozenset({GROOT.key_id})))
    assert out["verdict"] == "NOT_ESTABLISHED" and out["revocation"] == "not_pinned", (
        out["verdict"],
        out["failures"],
    )


# ---- replayed journal / replayed record -------------------------------------------------------------------------


def test_p07_a_replayed_line_fails_the_journal() -> None:
    pred = grant_predicate(one_grant(), AT)
    lines = _journal_lines([(pred, AT)])
    out = _verify([lines[0], lines[0]], _fresh_trust())
    assert out["verdict"] == "FAIL", out


def test_p08_one_dpop_proof_spent_by_two_records_fails_the_journal() -> None:
    """Two allows, same proof (jti) and different permits: per record each is allow (single-record judge), the journal
    must refuse the reuse."""
    p1 = grant_predicate(one_grant(), AT)
    p2 = copy.deepcopy(p1)
    p2["permitId"] = "p-second"
    lines = _journal_lines([(p1, AT), (p2, shift(AT, 1))])
    out = _verify(lines, _fresh_trust())
    assert out["verdict"] == "FAIL", (out["verdict"], out["failures"])


def test_p09_old_record_replayed_under_a_chain_that_revoked_the_signer_later_still_allows_as_of_at() -> (
    None
):
    """A revocation with revokedAt after the record's at does not reach back: allow (by design, time-relative)."""
    lists = revoking(entry("key", GATE.key_id, shift(AT, 60)))
    out = check_signed_record(
        _good_line(), PEMS, [], trust_from_doc(trust_doc(lists=lists))
    )
    assert out["decision"] == "allow", out


# ---- truncated chain ---------------------------------------------------------------------------------------------


def test_p10_truncated_chain_head_before_at_is_not_current() -> None:
    lists = revoking(entry("key", GATE.key_id, shift(AT, -60)))
    out = check_signed_record(
        _good_line(), PEMS, [], trust_from_doc(trust_doc(lists=lists[:1]))
    )
    assert (out["decision"], out["reason"]) == (
        "not_established",
        "revocation_not_current",
    ), out


def test_p11_chain_missing_its_first_list_is_refused() -> None:
    lists = revoking(entry("key", GATE.key_id, shift(AT, -60)))
    try:
        RevocationState.from_lists(lists[1:], [RLROOT.key_id], list_id="rl")
    except RevocationError:
        return
    raise AssertionError("a chain without list 1 folded")


def test_p12_journal_line_after_the_head_keeps_the_run_from_pass() -> None:
    late = "2026-08-01T00:00:00Z"  # after FRESH's head (2026-07-01)
    lines = _journal_lines(
        [
            (grant_predicate(one_grant(), AT), AT),
            (grant_predicate(one_grant(), late), late),
        ]
    )
    out = _verify(lines, _fresh_trust())
    assert (
        out["verdict"] != "PASS"
        and "line_2:revocation_not_current" in out["notEstablished"]
    ), out["verdict"]


# ---- deep nesting -----------------------------------------------------------------------------------------------


def test_p13_deeply_nested_payload_is_denied_never_raised() -> None:
    st = body_of(grant_predicate(one_grant(), AT), AT)
    deep = "[" * 100_000 + "]" * 100_000
    text = json.dumps(st, sort_keys=True, separators=(",", ":"))
    payload = text.replace('"ctx":{}', '"ctx":{"x":' + deep + "}").encode()
    out = check_signed_record(_signed_text(payload), PEMS, [], _fresh_trust())
    assert out["decision"] == "deny", out
    out = _verify([_signed_text(payload)], _fresh_trust())
    assert out["verdict"] == "FAIL"


def test_p14_deeply_nested_python_envelope_object_is_denied() -> None:
    deep: Any = []
    for _ in range(100_000):
        deep = [deep]
    env = json.loads(_good_line())
    env["extra"] = deep
    out = check_signed_record(env, PEMS, [], _fresh_trust())
    assert out["decision"] in ("deny", "allow"), (
        out
    )  # an extra envelope member is not read; never a raise


def test_p15_deeply_nested_certificate_is_refused_never_raised() -> None:
    deep: Any = {}
    for _ in range(50_000):
        deep = {"a": deep}
    cert = certificate(SESSION, GATE, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z")
    cert["body"]["tenant"] = deep
    out = check_signed_record(_good_line(signer=SESSION), PEMS, [cert], _fresh_trust())
    assert out["decision"] == "deny", out


# ---- oversize ints ----------------------------------------------------------------------------------------------


def _with_possession(**members: Any) -> str:
    pred = grant_predicate(one_grant(), AT)
    pred["authority"]["possession"].update(members)
    return line(pred, AT)


def test_p16_oversize_and_odd_iat_never_allow() -> None:
    for iat in (2**53, 2**63, 10**30, -(2**53), True, 1.5e9, "1780272000"):
        out = check_signed_record(_with_possession(iat=iat), PEMS, [], _fresh_trust())
        assert out["decision"] == "deny", (iat, out)


def test_p17_number_no_double_holds_is_refused() -> None:
    text = _with_possession(iat=1)
    env = json.loads(text)
    import base64

    payload = base64.b64decode(env["payload"]).replace(b'"iat":1', b'"iat":1e400')
    out = check_signed_record(_signed_text(payload), PEMS, [], _fresh_trust())
    assert out["decision"] == "deny", out


def test_p18_extreme_at_never_raises_and_never_allows_outside_the_chain() -> None:
    for at in (
        "9999-12-31T23:59:59.999999-23:59",
        "0001-01-01T00:00:00+23:59",
        "0000-01-01T00:00:00Z",
    ):
        out = check_signed_record(
            _good_line(at=AT).replace("", ""), PEMS, [], _fresh_trust()
        )  # sanity
        pred = grant_predicate(one_grant(), AT)
        st = body_of(pred, AT)
        st["predicate"]["at"] = at
        out = check_signed_record(
            _signed_text(json.dumps(st).encode()), PEMS, [], _fresh_trust()
        )
        assert out["decision"] in ("deny", "not_established"), (at, out)


# ---- duplicate keys ---------------------------------------------------------------------------------------------


def test_p19_duplicate_member_in_the_payload_is_refused() -> None:
    st = body_of(grant_predicate(one_grant(), AT), AT)
    text = json.dumps(st, sort_keys=True, separators=(",", ":"))
    dup = text.replace(
        '"decision":"allow"', '"decision":"deny","decision":"allow"'
    ).encode()
    assert dup != text.encode()
    out = check_signed_record(_signed_text(dup), PEMS, [], _fresh_trust())
    assert out["decision"] == "deny", out
    out = _verify([_signed_text(dup)], _fresh_trust())
    assert out["verdict"] == "FAIL"


def test_p20_duplicate_member_in_the_envelope_is_refused() -> None:
    text = _good_line()
    dup = text.replace('{"payload":', '{"payload":"e30=","payload":', 1)
    out = check_signed_record(dup, PEMS, [], _fresh_trust())
    assert out["decision"] == "deny", out


# ---- wrong epoch / time order -----------------------------------------------------------------------------------


def test_p21_time_reversed_chain_is_refused() -> None:
    lists = chain_of(("2026-07-01T00:00:00Z", []), ("2026-01-01T00:00:00Z", []))
    try:
        RevocationState.from_lists(lists, [RLROOT.key_id], list_id="rl")
    except RevocationError:
        return
    raise AssertionError("a chain whose second list is older folded")


def test_p22_offset_at_that_is_later_as_an_instant_is_not_current() -> None:
    at = "2026-07-01T09:00:00+09:00"  # == 2026-07-01T00:00:00Z, the head: current
    later = "2026-07-01T09:00:01+09:00"  # one second after the head as an instant, textually "earlier" than ...Z? no
    out = check_signed_record(
        line(grant_predicate(one_grant(), at), at), PEMS, [], _fresh_trust()
    )
    assert out["decision"] == "allow", out
    out = check_signed_record(
        line(grant_predicate(one_grant(), later), later), PEMS, [], _fresh_trust()
    )
    assert (out["decision"], out["reason"]) == (
        "not_established",
        "revocation_not_current",
    ), out


def test_p23_signer_revoked_at_is_judged_as_instants_with_offsets() -> None:
    lists = revoking(entry("key", GATE.key_id, "2026-05-31T23:00:00Z"))
    at = "2026-06-01T01:00:00+02:00"  # == 2026-05-31T23:00:00Z: revoked at exactly at
    out = check_signed_record(
        line(grant_predicate(one_grant(), at), at),
        PEMS,
        [],
        trust_from_doc(trust_doc(lists=lists)),
    )
    assert out["decision"] == "deny" and "signer_key_revoked" in out["problems"], out


def test_p24_exception_window_inverted_is_never_allow() -> None:
    """exception_body refuses an empty window at issue; a hand-built inverted body (signed by the writer) must still be
    outside the window at every at."""
    _, evidence = exception_parts()
    body = dict(
        evidence["exception"],
        notBefore="2026-12-31T00:00:00Z",
        expiresAt="2026-01-01T00:00:00Z",
    )
    assert governance.exception_shape_problem(body, {}) is None
    for at in ("2025-06-01T00:00:00Z", AT, "2027-06-01T00:00:00Z"):
        assert (
            governance.check_exception_call(
                body, TOOL, {"amount_cents": 1200, "currency": "USD"}, at
            )
            != "ok"
        )


# ---- the claims of the diff, one probe each -------------------------------------------------------------------


def test_p25_carried_policy_under_a_pinned_id_with_another_digest_is_refused() -> None:
    from probity_records.authority_vectors import authority_vectors

    cases = {c["id"]: c for c in authority_vectors()}
    for vid in ("RQ01", "RQ04", "RQ05"):
        c = cases[vid]
        out = judge(c["record"], c["delegations"], c["trust"])
        assert out["decision"] == "deny" and any(
            "quorum_policy_differs_from_pinned" in p for p in out["problems"]
        ), (vid, c["description"], out)


def test_p26_iat_exactly_skew_allows_and_skew_plus_one_denies() -> None:
    base = int(__import__("datetime").datetime.fromisoformat(AT).timestamp())
    t = _fresh_trust(possession_skew_seconds=120)
    assert (
        check_signed_record(_with_possession(iat=base - 120), PEMS, [], t)["decision"]
        == "allow"
    )
    assert (
        check_signed_record(_with_possession(iat=base + 121), PEMS, [], t)["decision"]
        == "deny"
    )


def test_p27_out_of_scope_records_are_never_allow() -> None:
    pred = grant_predicate(one_grant(), AT)
    for edit in (
        {"reason": "no_approval_required"},
        {"decision": "deny"},
        {"phase": "intent"},
    ):
        p = {**pred, **edit}
        out = check_signed_record(line(p, AT), PEMS, [], _fresh_trust())
        assert out["decision"] in ("not_established", "deny"), (edit, out)


def test_p28_a_session_key_certified_for_another_hierarchy_signs_no_record() -> None:
    """Delegation hierarchies are disjoint (signing.DelegationScope); an identity- or authority-hierarchy session key,
    certified by a pinned root, must not be accepted as a record signer."""
    from probity_records.core import canonical
    from probity_records.signing import DELEGATION_DOMAIN

    for hierarchy, custody in (("identity", "ours"), ("authority", "customer")):
        cert = certificate(
            SESSION, GATE, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z"
        )
        cert["body"]["hierarchy"], cert["body"]["custody"] = hierarchy, custody
        cert["sig"] = _b64(GATE.sign(DELEGATION_DOMAIN + canonical(cert["body"])))
        out = check_signed_record(
            _good_line(signer=SESSION), PEMS, [cert], _fresh_trust()
        )
        assert out["decision"] != "allow", (hierarchy, custody, out)


def test_p28b_the_journal_also_takes_a_session_key_of_another_hierarchy_as_a_record_signer() -> (
    None
):
    """The same certificate in the journal's keys file: the journal reader (pre-existing code) accepts it too."""
    from probity_records.core import canonical
    from probity_records.signing import DELEGATION_DOMAIN

    cert = certificate(SESSION, GATE, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z")
    cert["body"]["hierarchy"] = "identity"
    cert["sig"] = _b64(GATE.sign(DELEGATION_DOMAIN + canonical(cert["body"])))
    lines = _journal_lines([(grant_predicate(one_grant(), AT), AT)], signer=SESSION)
    out = _verify(
        lines, _fresh_trust(), keys=(json.dumps(cert, sort_keys=True) + "\n").encode()
    )
    assert out["verified"] == 0, (
        "journal verified a line signed by an identity-hierarchy session key",
        out["verdict"],
        out["failures"],
    )


def test_p29_journal_with_a_non_utf8_line_gives_a_verdict_never_a_raise() -> None:
    """verify_journal's new docstring: 'Nothing a record holds makes this raise'."""
    good = _journal_lines([(grant_predicate(one_grant(), AT), AT)])[0]
    try:
        out = _verify([], _fresh_trust(), raw=good.encode() + b"\n" + b"\xff\xfe\n")
    except Exception as exc:  # noqa: BLE001
        raise AssertionError(
            f"verify_journal raised {type(exc).__name__}: {exc}"
        ) from None
    assert out["verdict"] == "FAIL"


def test_p29b_a_signed_checkpoint_with_a_text_key_provenance_gives_a_verdict_never_a_raise() -> (
    None
):
    """The run-level custody check reads the checkpoint the writer signed; a keyProvenance that is not an object must
    be a failure, never a traceback (the same 'nothing a record holds makes this raise' claim)."""
    lines = _journal_lines([(grant_predicate(one_grant(), AT), AT)])
    head = _line_hash(lines[0].encode())
    for provenance in ("x", ["aws-kms"], {"backend": "delegated", "root": "x"}):
        cp = {
            "_type": "https://in-toto.io/Statement/v1",
            "predicate": {"count": 1, "head": head, "keyProvenance": provenance},
            "predicateType": "checkpoint",
            "subject": [],
        }
        env = sign_envelope(GATE, json.dumps(cp).encode())
        d = _workdir()
        (d / JOURNAL_FILE).write_text(lines[0] + "\n")
        trust = Trust(
            grant_root_key_ids=frozenset({GROOT.key_id}),
            key_custody={GATE.key_id: "aws-kms"},
            revocations=RevocationState.from_lists(FRESH, [RLROOT.key_id], list_id="rl"),
        )
        try:
            out = verify_journal(d, PEMS, env, trust=trust)
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(
                f"verify_journal raised {type(exc).__name__} on keyProvenance {provenance!r}"
            ) from None
        assert out["verdict"] == "FAIL", (provenance, out["verdict"], out["failures"])


def test_p32_the_verdict_does_not_turn_on_the_order_of_two_certificates_for_one_session_key() -> (
    None
):
    covering = certificate(
        SESSION, GATE, "2026-05-31T23:55:00Z", "2026-06-01T00:05:00Z"
    )
    elsewhere = certificate(
        SESSION, GATE, "2026-05-01T00:00:00Z", "2026-05-01T00:10:00Z"
    )
    record = _good_line(signer=SESSION)
    a = check_signed_record(record, PEMS, [covering, elsewhere], _fresh_trust())[
        "decision"
    ]
    b = check_signed_record(record, PEMS, [elsewhere, covering], _fresh_trust())[
        "decision"
    ]
    assert a == b, ("order of the supplied certificates decides the verdict", a, b)


def test_p30_journal_keys_file_line_of_odd_json_gives_a_verdict_never_a_raise() -> None:
    good = _journal_lines([(grant_predicate(one_grant(), AT), AT)])
    for keys_line in (
        b'{"body":{"format":"probity-key-delegation/v2"},"sig":"x"}\n',
        b'{"body":[],"sig":1}\n',
        b'{"body":{"format":["x"]},"sig":"x"}\n',
    ):
        try:
            out = _verify(good, _fresh_trust(), keys=keys_line)
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(
                f"verify_journal raised {type(exc).__name__} on keys line {keys_line!r}"
            ) from None
        assert out["verdict"] == "FAIL", (keys_line, out["verdict"])


# ---- the r2 repair: one signer rule in both readers, a verdict for every input, a typed trust ------------------------


def _cert(
    hierarchy: str = "record",
    custody: str = "ours",
    nb: str = "2026-05-31T23:55:00Z",
    na: str = "2026-06-01T00:05:00Z",
) -> dict[str, Any]:
    """A certificate for SESSION from GATE, re-signed after the scope is stated."""
    from probity_records.core import canonical
    from probity_records.signing import DELEGATION_DOMAIN

    cert = certificate(SESSION, GATE, nb, na)
    cert["body"].update(hierarchy=hierarchy, custody=custody)
    cert["sig"] = _b64(GATE.sign(DELEGATION_DOMAIN + canonical(cert["body"])))
    return cert


def _keys_file(*certs: dict[str, Any]) -> bytes:
    return "".join(json.dumps(c, sort_keys=True) + "\n" for c in certs).encode()


@pytest.mark.parametrize(
    ("hierarchy", "custody"),
    [
        (h, c)
        for h in ("identity", "authority")
        for c in ("ours", "customer", "custodian")
    ],
)
def test_a_session_key_of_another_hierarchy_signs_no_record_in_either_reader(
    hierarchy: str, custody: str
) -> None:
    cert = _cert(hierarchy, custody)
    out = check_signed_record(_good_line(signer=SESSION), PEMS, [cert], _fresh_trust())
    assert (out["decision"], out["reason"]) == ("deny", "record_delegation_invalid"), (
        out
    )
    lines = _journal_lines([(grant_predicate(one_grant(), AT), AT)], signer=SESSION)
    report = _verify(lines, _fresh_trust(), keys=_keys_file(cert))
    assert report["verified"] == 0 and report["verdict"] == "FAIL", report["failures"]
    assert any(
        f.endswith("session_key_delegation_invalid:delegation_hierarchy_not_record")
        for f in report["failures"]
    )


def test_a_record_session_key_under_every_valid_custody_signs_in_both_readers() -> None:
    for custody in ("ours", "custodian"):
        cert = _cert("record", custody)
        out = check_signed_record(
            _good_line(signer=SESSION), PEMS, [cert], _fresh_trust()
        )
        assert out["decision"] == "allow", (custody, out)
        lines = _journal_lines([(grant_predicate(one_grant(), AT), AT)], signer=SESSION)
        report = _verify(lines, _fresh_trust(), keys=_keys_file(cert))
        assert report["verified"] == 1 and report["failures"] == [], (
            custody,
            report["failures"],
        )


def test_the_verdict_is_the_same_in_every_order_of_the_certificates() -> None:
    import itertools

    covering, elsewhere = (
        _cert(),
        _cert(nb="2026-05-01T00:00:00Z", na="2026-05-01T00:10:00Z"),
    )
    record = _good_line(signer=SESSION)
    lines = _journal_lines([(grant_predicate(one_grant(), AT), AT)], signer=SESSION)
    for order in itertools.permutations([covering, elsewhere, copy.deepcopy(covering)]):
        out = check_signed_record(record, PEMS, list(order), _fresh_trust())
        assert (out["decision"], out["reason"]) == (
            "deny",
            "record_delegation_invalid",
        ), order
        report = _verify(lines, _fresh_trust(), keys=_keys_file(*order))
        assert report["verified"] == 0 and report["verdict"] == "FAIL"
    # one certificate repeated is one certificate
    for count in (1, 2, 3):
        certs = [copy.deepcopy(covering) for _ in range(count)]
        assert (
            check_signed_record(record, PEMS, certs, _fresh_trust())["decision"]
            == "allow"
        ), count
        assert (
            _verify(lines, _fresh_trust(), keys=_keys_file(*certs))["failures"] == []
        ), count


def test_a_permit_is_signed_by_an_authority_session_key_only() -> None:
    from datetime import UTC, datetime

    from probity_records import Signer, delegate, sign_permit, verify_permit
    from probity_records.signing import DelegationScope

    root, start = Signer.generate(), datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
    claims = {"issuedAt": "2026-11-23T12:05:00.000000Z", "permitId": "p"}
    for hierarchy in ("record", "identity"):
        key = delegate(root, DelegationScope(hierarchy, "ours", "t", 600), now=start)
        assert verify_permit(sign_permit(key, claims), root.public_pem()) is None, (
            hierarchy
        )
    key = delegate(root, DelegationScope("authority", "ours", "t", 600), now=start)
    assert verify_permit(sign_permit(key, claims), root.public_pem()) is not None


def test_a_journal_is_never_written_by_a_key_certified_for_another_hierarchy(
    tmp_path: Path,
) -> None:
    from datetime import UTC, datetime

    from probity_records import Journal, Signer, SigningError, delegate
    from probity_records.clock import FixedClock, from_datetime
    from probity_records.signing import DelegationScope

    start = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
    for hierarchy in ("identity", "authority"):
        key = delegate(
            Signer.generate(), DelegationScope(hierarchy, "ours", "t", 600), now=start
        )
        with pytest.raises(SigningError, match="another hierarchy"):
            Journal(tmp_path / hierarchy, key, clock=FixedClock(from_datetime(start)))


def test_a_declared_window_at_the_top_of_its_range_is_read_not_overflowed(
    tmp_path: Path,
) -> None:
    from datetime import UTC, datetime, timedelta

    from probity_records import Signer, SigningError, delegate
    from probity_records.signing import DelegationScope, verify_delegation

    top = 2**53 - 1
    cert = _cert()
    cert["body"]["windowS"] = top
    from probity_records.core import canonical
    from probity_records.signing import DELEGATION_DOMAIN

    cert["sig"] = _b64(GATE.sign(DELEGATION_DOMAIN + canonical(cert["body"])))
    assert verify_delegation(cert, [GATE.public]).scope.window_s == top
    lines = _journal_lines([(grant_predicate(one_grant(), AT), AT)], signer=SESSION)
    assert _verify(lines, _fresh_trust(), keys=_keys_file(cert))["failures"] == []
    assert (
        check_signed_record(_good_line(signer=SESSION), PEMS, [cert], _fresh_trust())[
            "decision"
        ]
        == "allow"
    )
    # an unsigned one of the same size is refused by name, never an OverflowError
    cert["sig"] = _b64(b"x" * 64)
    report = _verify(lines, _fresh_trust(), keys=_keys_file(cert))
    assert (
        report["verdict"] == "FAIL" and "delegation_unverified" in report["failures"][0]
    )
    # the key that issues one: no default lifetime for a window a timedelta cannot hold, and none past the year 9999
    root, scope = Signer.generate(), DelegationScope("record", "ours", "t", top)
    start = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
    with pytest.raises(SigningError, match="explicit lifetime"):
        delegate(root, scope, now=start)
    assert (
        delegate(root, scope, now=start, lifetime=timedelta(hours=1)).certificate[
            "body"
        ]["windowS"]
        == top
    )
    with pytest.raises(SigningError, match="last instant"):
        delegate(
            root,
            scope,
            now=datetime(9999, 12, 31, tzinfo=UTC),
            lifetime=timedelta(days=2),
        )


@pytest.mark.parametrize("bad", ["false", "", 0, 1, None, [], "true"])
def test_a_waiver_that_is_not_a_bool_is_refused_wherever_it_is_read(bad: Any) -> None:
    with pytest.raises(TypeError, match="waive_revocation is a bool"):
        Trust(waive_revocation=bad)
    doc = trust_doc()
    doc["waiveRevocation"] = bad
    with pytest.raises(TypeError, match="waive_revocation is a bool"):
        trust_from_doc(doc)
    assert Trust(waive_revocation=True).revocation_status == "waived"
    assert Trust(waive_revocation=False).revocation_status == "not_pinned"


@pytest.mark.parametrize("skew", [True, False, -1, 1.5, "120", None])
def test_a_skew_that_is_not_whole_seconds_and_a_profile_nobody_defined_are_refused(
    skew: Any,
) -> None:
    with pytest.raises(TypeError, match="possession_skew_seconds"):
        Trust(possession_skew_seconds=skew)
    for profile in ("Strict", "", "autonomous", None):
        with pytest.raises(ValueError, match="identity_profile_unknown"):
            Trust(identity_profile=profile)  # type: ignore[arg-type]
    assert Trust(possession_skew_seconds=0).possession_skew_seconds == 0


# -- every record, line, checkpoint and note gets a verdict --------------------------------------------------------


def _two_good_lines() -> list[bytes]:
    return [
        x.encode() for x in _journal_lines([(grant_predicate(one_grant(), AT), AT)] * 2)
    ]


def _checkpoint(
    raw_lines: list[bytes],
    provenance: Any = None,
    signer: Any = GATE,
    predicate: Any = None,
) -> dict:
    from probity_records.core import statement
    from probity_records.journal import CHECKPOINT_TYPE, JOURNAL_SUBJECT

    head = _line_hash(raw_lines[-1].rstrip(b"\n"))
    pred = (
        predicate
        if predicate is not None
        else {"at": AT, "count": len(raw_lines), "head": head}
    )
    if predicate is None and provenance is not None:
        pred["keyProvenance"] = provenance
    body = statement(JOURNAL_SUBJECT, head, CHECKPOINT_TYPE, pred)
    return sign_envelope(
        signer, json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    )


def test_a_line_that_is_not_utf8_fails_that_line_and_the_chain_goes_on_over_its_bytes() -> (
    None
):
    good = _two_good_lines()
    junk = b'{"payload":"' + b"\xff\xfe\xc3\x28" + b'"}'
    for bad in (junk, b"\xff\xfe", b"\xef\xbb\xbf" + good[1], b"\x00"):
        out = _verify([], _fresh_trust(), raw=good[0] + b"\n" + bad + b"\n")
        assert (
            out["verdict"] == "FAIL" and out["records"] == 2 and out["verified"] == 1
        ), (bad, out["failures"])
        assert [f for f in out["failures"] if f.startswith("line_2:")], bad
    # a third line chained over the raw bytes of the second is not a broken chain: the hash is of the bytes written
    third = _journal_lines([(grant_predicate(one_grant(), AT), AT)])[0]
    st = json.loads(__import__("base64").b64decode(json.loads(third)["payload"]))
    st["predicate"].update(seq=3, prev=_line_hash(junk))
    chained = _signed_text(json.dumps(st, sort_keys=True).encode())
    out = _verify(
        [],
        _fresh_trust(),
        raw=good[0] + b"\n" + junk + b"\n" + chained.encode() + b"\n",
    )
    assert out["records"] == 3 and not [
        f for f in out["failures"] if f.startswith("line_3:chain_broken")
    ], out["failures"]


def test_only_ascii_whitespace_makes_a_line_blank_in_either_end_of_line_style() -> None:
    good = _two_good_lines()
    for blank in (b"", b"   ", b"\t", b"\r", b"\x0b\x0c"):
        out = _verify([], _fresh_trust(), raw=good[0] + b"\n" + blank + b"\n")
        assert out["records"] == 1 and out["failures"] == [], (blank, out["failures"])
    for other in (" ", " ", "　", "\u0085", "﻿", "\x1c"):
        out = _verify([], _fresh_trust(), raw=good[0] + b"\n" + other.encode() + b"\n")
        assert out["records"] == 2 and out["verdict"] == "FAIL", (
            other,
            out["failures"],
        )
    # a journal a Windows writer ended with CRLF: the hash is of the bytes up to the newline, the carriage return too
    st0 = json.loads(__import__("base64").b64decode(json.loads(good[0])["payload"]))
    crlf = good[0] + b"\r"
    st1 = json.loads(__import__("base64").b64decode(json.loads(good[1])["payload"]))
    st1["predicate"]["prev"] = _line_hash(crlf)
    second = _signed_text(json.dumps(st1, sort_keys=True).encode()).encode() + b"\r"
    out = _verify([], _fresh_trust(), raw=crlf + b"\n" + second + b"\n")
    assert out["records"] == 2 and out["failures"] == [] and st0 is not None, out[
        "failures"
    ]


@pytest.mark.parametrize(
    "provenance",
    [
        "x",
        ["aws-kms"],
        7,
        True,
        {"backend": "delegated", "root": "x"},
        {"backend": "delegated", "root": ["a"]},
        {"backend": "delegated"},
    ],
)
def test_a_key_provenance_that_states_no_custody_fails_only_when_a_custody_is_pinned(
    provenance: Any,
) -> None:
    raw_lines = _two_good_lines()
    raw = b"\n".join(raw_lines) + b"\n"
    cp = _checkpoint(raw_lines, provenance)
    pinned = _fresh_trust(key_custody={GATE.key_id: "aws-kms"})
    out = _verify([], pinned, raw=raw)  # no checkpoint
    assert "key_custody_checkpoint_missing" in out["failures"]
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(raw)
    out = verify_journal(d, PEMS, cp, trust=pinned)
    assert (
        out["verdict"] == "FAIL"
        and "key_custody_provenance_malformed" in out["failures"]
    ), out["failures"]
    free = verify_journal(d, PEMS, cp, trust=_fresh_trust())
    assert not [f for f in free["failures"] if f.startswith("key_custody")], free[
        "failures"
    ]


def test_a_custody_the_checkpoint_states_is_compared_for_a_plain_and_a_delegated_key() -> (
    None
):
    raw_lines = _two_good_lines()
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(b"\n".join(raw_lines) + b"\n")
    pinned = _fresh_trust(key_custody={GATE.key_id: "aws-kms"})
    for provenance, ok in (
        ({"backend": "aws-kms"}, True),
        ({"backend": "local"}, False),
        ({"backend": "delegated", "root": {"backend": "aws-kms"}}, True),
        ({"backend": "delegated", "root": {"backend": "local"}}, False),
    ):
        out = verify_journal(d, PEMS, _checkpoint(raw_lines, provenance), trust=pinned)
        assert (out["failures"] == []) is ok, (provenance, out["failures"])


def test_a_custody_or_a_checkpoint_spaced_otherwise_is_never_trimmed_to_a_match() -> None:
    # whitespace-separators: a backend name is compared as written, padding and foreign spaces included; whitespace
    # JSON allows between tokens changes nothing, and a space JSON does not allow there is the checkpoint's failure.
    from probity_records.core import statement
    from probity_records.journal import CHECKPOINT_TYPE, JOURNAL_SUBJECT

    raw_lines = _two_good_lines()
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(b"\n".join(raw_lines) + b"\n")
    pinned = _fresh_trust(key_custody={GATE.key_id: "aws-kms"})
    for backend in ("aws-kms ", " aws-kms", "aws-kms\n", "aws-kms\t", "aws\u00a0kms", "aws-kms\u200b", "aws kms"):
        out = verify_journal(d, PEMS, _checkpoint(raw_lines, {"backend": backend}), trust=pinned)
        assert out["failures"] == [
            f"key_custody_differs:{GATE.key_id[:12]}:{backend}:aws-kms"
        ], (backend, out["failures"])
    head = _line_hash(raw_lines[-1])
    pred = {"at": AT, "count": 2, "head": head, "keyProvenance": {"backend": "aws-kms"}}
    text = json.dumps(statement(JOURNAL_SUBJECT, head, CHECKPOINT_TYPE, pred), indent="\t", separators=(" ,\r\n", " :  "))
    out = verify_journal(d, PEMS, sign_envelope(GATE, text.encode()), trust=pinned)
    assert out["failures"] == [] and out["checkpoint"] == "matches", out["failures"]
    foreign = text.replace(" :  ", ":\u00a0", 1).encode()
    out = verify_journal(d, PEMS, sign_envelope(GATE, foreign), trust=pinned)
    assert out["failures"] == ["checkpoint_invalid:jcs_refused:Syntax"], out["failures"]


def test_a_writer_killed_after_its_checkpoint_keeps_the_custody_check_and_never_passes() -> (
    None
):
    # concurrency-crash: the checkpoint was signed over two lines, then the writer was killed mid-append (a torn tail)
    # or after appending a whole third line it never checkpointed. The custody stage still judges the signed checkpoint.
    raw_lines = _two_good_lines()
    third = _journal_lines([(grant_predicate(one_grant(), AT), AT)] * 3)[2].encode()
    whole = b"\n".join(raw_lines) + b"\n"
    for provenance, ok in (({"backend": "aws-kms"}, True), ({"backend": "local"}, False)):
        cp = _checkpoint(raw_lines, provenance)
        pinned = _fresh_trust(key_custody={GATE.key_id: "aws-kms"})
        for tail, crash in ((third[:17], "torn"), (third + b"\n", "unchecked")):
            d = _workdir()
            (d / JOURNAL_FILE).write_bytes(whole + tail)
            out = verify_journal(d, PEMS, cp, trust=pinned)
            custody = [f for f in out["failures"] if f.startswith("key_custody")]
            assert out["verdict"] != "PASS", (crash, provenance, out)
            assert not [f for f in out["failures"] if f.startswith("record_check_raised")]
            assert custody == ([] if ok else [f"key_custody_differs:{GATE.key_id[:12]}:local:aws-kms"]), (
                crash,
                out["failures"],
            )
            if crash == "torn":
                assert out["tornTailBytes"] == 17 and out["records"] == 2, out
            else:
                assert "checkpoint_count_mismatch:2:3" in out["failures"], out["failures"]


@pytest.mark.parametrize(
    "predicate", ["x", ["count"], 7, None, {"count": "1"}, {"count": 2}, {}]
)
def test_a_checkpoint_whose_statement_is_not_a_predicate_object_is_invalid_never_a_raise(
    predicate: Any,
) -> None:
    from probity_records.core import statement
    from probity_records.journal import CHECKPOINT_TYPE, JOURNAL_SUBJECT

    raw_lines = _two_good_lines()
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(b"\n".join(raw_lines) + b"\n")
    body = statement(JOURNAL_SUBJECT, "0" * 64, CHECKPOINT_TYPE, {})
    body["predicate"] = predicate
    cp = sign_envelope(GATE, json.dumps(body).encode())
    pinned = _fresh_trust(key_custody={GATE.key_id: "aws-kms"})
    out = verify_journal(d, PEMS, cp, trust=pinned)
    assert out["verdict"] == "FAIL" and out["checkpoint"] in {"invalid", "mismatch"}, (
        out["failures"]
    )
    cp = sign_envelope(GATE, json.dumps([predicate]).encode())
    assert verify_journal(d, PEMS, cp, trust=pinned)["checkpoint"] == "invalid"


@pytest.mark.parametrize("member", ["payload", "payloadType", "signatures"])
@pytest.mark.parametrize(
    "value",
    [None, 7, True, [], {}, "x", [[]], [{}], ["x"], [{"sig": 1}], 1e300, [None]],
)
def test_an_envelope_member_of_any_json_type_is_a_failed_line_never_a_raise(
    member: str, value: Any
) -> None:
    env = json.loads(_good_line())
    env[member] = value
    lines = [json.dumps(env)]
    out = _verify(lines, _fresh_trust())
    assert out["verdict"] == "FAIL" and out["records"] == 1 and out["verified"] == 0, (
        out["failures"]
    )
    assert (
        check_signed_record(json.dumps(env), PEMS, [], _fresh_trust())["decision"]
        == "deny"
    )


@pytest.mark.parametrize("note", [b"x", 7, ["a"], {"a": 1}, True])
def test_a_witnessed_note_that_is_not_text_is_refused_never_a_raise(note: Any) -> None:
    raw_lines = _two_good_lines()
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(b"\n".join(raw_lines) + b"\n")
    trust = _fresh_trust(witness_policy="x")
    out = verify_journal(
        d, PEMS, _checkpoint(raw_lines), trust=trust, witnessed_checkpoint=note
    )
    assert out["verdict"] == "FAIL" and out["witnessed"] == {"status": "refused"}, out[
        "failures"
    ]
    assert "witnessed_checkpoint_invalid:note_not_text" in out["failures"]


@pytest.mark.parametrize(
    "stage", ["_loss_report", "_check_witnessed", "_check_custody", "_cross_checks"]
)
def test_a_run_level_stage_that_raises_refuses_the_run_never_a_traceback(
    stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from probity_records import journal

    def boom(*args: Any, **kw: Any) -> Any:
        raise RuntimeError(stage)

    monkeypatch.setattr(journal, stage, boom)
    raw_lines = _two_good_lines()
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(b"\n".join(raw_lines) + b"\n")
    trust = _fresh_trust(witness_policy="x", key_custody={GATE.key_id: "local"})
    out = verify_journal(
        d,
        PEMS,
        _checkpoint(raw_lines, {"backend": "local"}),
        trust=trust,
        witnessed_checkpoint="n",
    )
    assert (
        out["verdict"] == "FAIL"
        and "record_check_raised:RuntimeError" in out["failures"]
    ), out["failures"]


def test_a_checkpoint_stage_that_raises_refuses_the_run_never_a_traceback() -> None:
    from collections.abc import Mapping

    class Hostile(Mapping[str, Any]):
        def __getitem__(self, key: str) -> Any:
            raise RuntimeError("hostile")

        def __iter__(self) -> Iterator[str]:
            raise RuntimeError("hostile")

        def __len__(self) -> int:
            return 1

    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(b"\n".join(_two_good_lines()) + b"\n")
    out = verify_journal(d, PEMS, Hostile(), trust=_fresh_trust())
    assert (
        out["verdict"] == "FAIL"
        and "record_check_raised:RuntimeError" in out["failures"]
    ), out["failures"]


@pytest.mark.parametrize("exc", [RuntimeError, KeyError, OverflowError, RecursionError])
def test_a_per_record_check_that_raises_is_a_deny_never_a_traceback(
    exc: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    from probity_records import authority

    def boom(*args: Any, **kw: Any) -> Any:
        raise exc("hostile")

    monkeypatch.setattr(authority, "_judge_signed", boom)
    out = check_signed_record(_good_line(), PEMS, [], _fresh_trust())
    assert (out["decision"], out["reason"]) == (
        "deny",
        f"record_check_raised:{exc.__name__}",
    ), out


# -- a run whose revocation is not pinned is never PASS ------------------------------------------------------------


def _no_approval_journal(at: str = AT) -> tuple[bytes, dict]:
    from probity_records.authority_vectors import predicate

    pred = predicate("no_approval_required", None)
    raw_lines = [x.encode() for x in _journal_lines([(pred, at)])]
    return b"\n".join(raw_lines) + b"\n", _checkpoint(raw_lines)


@pytest.mark.parametrize(
    ("trust", "verdict", "revocation"),
    [
        (None, "NOT_ESTABLISHED", "not_pinned"),
        (Trust(), "NOT_ESTABLISHED", "not_pinned"),
        (Trust(waive_revocation=True), "PASS", "waived"),
    ],
)
def test_no_revocation_chain_and_no_waiver_keeps_a_matching_journal_from_pass(
    trust: Trust | None, verdict: str, revocation: str
) -> None:
    raw, checkpoint = _no_approval_journal()
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(raw)
    out = verify_journal(d, PEMS, checkpoint, trust=trust)
    assert (out["failures"], out["checkpoint"]) == ([], "matches")
    assert (out["verdict"], out["revocation"]) == (verdict, revocation)


def test_a_current_chain_passes_and_a_chain_older_than_the_record_does_not() -> None:
    raw, checkpoint = _no_approval_journal()
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(raw)
    current = Trust(revocations=RevocationState.from_lists(FRESH, [RLROOT.key_id], list_id="rl"))
    assert verify_journal(d, PEMS, checkpoint, trust=current)["verdict"] == "PASS"
    stale = chain_of(("2026-01-01T00:00:00Z", []), ("2026-02-01T00:00:00Z", []))
    out = verify_journal(
        d,
        PEMS,
        checkpoint,
        trust=Trust(revocations=RevocationState.from_lists(stale, [RLROOT.key_id], list_id="rl")),
    )
    assert out["verdict"] == "NOT_ESTABLISHED" and out["notEstablished"] == [
        "line_1:revocation_not_current",
        "checkpoint:revocation_not_current",
    ]


@pytest.mark.parametrize(
    "hierarchy",
    ["Record", "RECORD", "record ", " record", "record\n", "récord", "ｒecord"],
)
def test_a_hierarchy_spelled_another_way_is_not_the_record_hierarchy(
    hierarchy: str,
) -> None:
    cert = _cert()
    cert["body"]["hierarchy"] = hierarchy
    from probity_records.core import canonical
    from probity_records.signing import DELEGATION_DOMAIN

    cert["sig"] = _b64(GATE.sign(DELEGATION_DOMAIN + canonical(cert["body"])))
    out = check_signed_record(_good_line(signer=SESSION), PEMS, [cert], _fresh_trust())
    assert (out["decision"], out["reason"]) == ("deny", "record_delegation_invalid"), (
        out
    )
    lines = _journal_lines([(grant_predicate(one_grant(), AT), AT)], signer=SESSION)
    assert _verify(lines, _fresh_trust(), keys=_keys_file(cert))["verified"] == 0


def test_a_certificate_the_writer_was_killed_in_the_middle_of_is_not_read() -> None:
    cert = _keys_file(_cert())
    lines = _journal_lines([(grant_predicate(one_grant(), AT), AT)], signer=SESSION)
    whole = _verify(lines, _fresh_trust(), keys=cert)
    assert whole["verified"] == 1 and whole["failures"] == []
    torn = _verify(
        lines, _fresh_trust(), keys=cert.rstrip(b"\n")
    )  # the append never reached its newline
    assert torn["verified"] == 0 and torn["verdict"] == "FAIL"
    half = _verify(lines, _fresh_trust(), keys=cert[: len(cert) // 2])
    assert half["verified"] == 0 and half["verdict"] == "FAIL"


@pytest.mark.parametrize("backend", ["AWS-KMS", "aws-kms ", "Aws-Kms", "aws_kms"])
def test_a_custody_is_compared_exactly_not_by_case_or_spacing(backend: str) -> None:
    raw_lines = _two_good_lines()
    d = _workdir()
    (d / JOURNAL_FILE).write_bytes(b"\n".join(raw_lines) + b"\n")
    pinned = _fresh_trust(key_custody={GATE.key_id: "aws-kms"})
    out = verify_journal(
        d, PEMS, _checkpoint(raw_lines, {"backend": backend}), trust=pinned
    )
    assert out["verdict"] == "FAIL" and any(
        f.startswith("key_custody_differs") for f in out["failures"]
    )
