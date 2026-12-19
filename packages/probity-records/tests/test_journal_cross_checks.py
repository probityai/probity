"""Cross-checks of the conditional append and the signer report, each labelled by how its input was built and never by
the code under test: the error class of every outside expectation, torn tails met by conditional appenders, threads
and processes racing on one head, both readers of a signed payload that is not admitted JSON, a product of signers,
payloads, payload types, junk signatures and input forms read by both readers, and the shared vectors' named signers
re-verified with ``cryptography`` alone."""

from __future__ import annotations

import base64
import decimal
import fractions
import hashlib
import itertools
import json
import multiprocessing
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)
from probity_records import (
    Journal,
    JournalHead,
    JournalHeadMismatch,
    Signer,
    verify_journal,
)
from probity_records.authority import Trust, check_signed_record
from probity_records.clock import FixedClock, from_datetime
from probity_records.core import (
    IN_TOTO_PAYLOAD_TYPE,
    STATEMENT_TYPE,
    canonical,
    pae,
    sign_envelope,
)
from probity_records.journal import GENESIS, JOURNAL_FILE, KEYS_FILE, _line_hash
from probity_records.signing import DELEGATION_DOMAIN, DelegationScope, delegate

START = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
CLOCK = FixedClock(from_datetime(START + timedelta(seconds=1)))
AT = "2026-11-23T12:00:01.000000Z"
RECORD = DelegationScope("record", "ours", "tenant-a", 600)
IDENTITY = DelegationScope("identity", "ours", "tenant-a", 600)
TYPE = "https://example.test/t"
WAIVED = Trust(waive_revocation=True)
LOCK_FILE = JOURNAL_FILE + ".lock"
INVALID = "journal_expect_head_invalid"


def _note(journal: Journal, i: int, **kwargs: Any) -> dict[str, Any]:
    return journal.append(TYPE, f"s{i}", "0" * 64, {"phase": "note", "i": i}, **kwargs)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _kid(public: Ed25519PublicKey) -> str:
    return hashlib.sha256(public.public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()


# == expect_head ======================================================================================================


class _Index:
    def __index__(self) -> int:
        return 1


class _LyingObject:
    __hash__ = object.__hash__

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False


class _DigestStr(str):
    pass


class _Seq(int):
    pass


# A str of the wrong content is a ValueError; every other shape outside the set is a TypeError.
_VALUE_ERRORS = ["", "0" * 63, "0" * 65, "A" * 64, "g" * 64, "０" * 64, "0" * 63 + "\x00", "٠" * 64,
                 "0" * 1_000_000, "\ud800" * 64]
_TYPE_ERRORS = [-1, -(10**4300), True, False, 1.0, 0.0, float("nan"), b"0" * 64, bytearray(b"0" * 64),
                memoryview(b"0" * 64), decimal.Decimal(1), fractions.Fraction(1), complex(1), _Index(), _LyingObject(),
                [0], {}, ("0" * 64,), _DigestStr("0" * 64), _Seq(1), object()]


@pytest.mark.parametrize(("value", "kind"), [(v, ValueError) for v in _VALUE_ERRORS]
                         + [(v, TypeError) for v in _TYPE_ERRORS],  # explicit ids: pytest's str() of -(10**4300) raises
                         ids=[f"value{i}" for i in range(len(_VALUE_ERRORS))]
                         + [f"type{i}" for i in range(len(_TYPE_ERRORS))])
def test_each_outside_expectation_raises_its_error_class_before_the_lock(tmp_path: Path, value: Any,
                                                                          kind: type) -> None:
    journal = Journal(tmp_path, Signer.generate(), clock=CLOCK)
    with pytest.raises(Exception) as raised:
        _note(journal, 0, expect_head=value)
    assert type(raised.value) is kind, (type(raised.value), raised.value)
    assert str(raised.value).startswith(f"{INVALID}: ")
    assert not (tmp_path / LOCK_FILE).exists()
    assert not (tmp_path / JOURNAL_FILE).exists()


def test_a_file_holding_only_a_torn_tail_moves_the_head_to_the_cut_line(tmp_path: Path) -> None:
    signer = Signer.generate()
    (tmp_path / JOURNAL_FILE).write_bytes(b'{"payload":"tor')
    journal = Journal(tmp_path, signer, clock=CLOCK)
    assert journal.head() == JournalHead(0, GENESIS)
    for stale in (GENESIS, 0):
        with pytest.raises(JournalHeadMismatch) as refused:
            _note(journal, 0, expect_head=stale)
        lines = (tmp_path / JOURNAL_FILE).read_bytes().splitlines()
        assert len(lines) == 1 and refused.value.head == JournalHead(1, _line_hash(lines[0]))
    envelope = _note(journal, 0, expect_head=1)
    lines = (tmp_path / JOURNAL_FILE).read_bytes().splitlines()
    assert json.loads(base64.b64decode(envelope["payload"]))["predicate"]["prev"] == _line_hash(lines[0])
    report = verify_journal(tmp_path, [signer.public_pem()], journal.checkpoint(), trust=WAIVED)
    assert (report["verdict"], report["records"]) == ("PASS", 2), report["failures"]


def test_a_torn_tail_cut_by_one_conditional_appender_refuses_the_other_too(tmp_path: Path) -> None:
    signer = Signer.generate()
    mine, theirs = Journal(tmp_path, signer, clock=CLOCK), Journal(tmp_path, signer, clock=CLOCK)
    _note(mine, 0)
    seen = mine.head()
    with (tmp_path / JOURNAL_FILE).open("ab") as fh:
        fh.write(b"{")
    for journal in (theirs, mine):
        with pytest.raises(JournalHeadMismatch):
            _note(journal, 1, expect_head=seen.digest)
    assert len((tmp_path / JOURNAL_FILE).read_bytes().splitlines()) == 2  # the first line and one torn-tail line


@pytest.mark.parametrize("by_seq", [False, True])
@pytest.mark.parametrize("shared", [False, True])
def test_threads_racing_on_one_head_append_exactly_once(tmp_path: Path, shared: bool, by_seq: bool) -> None:
    """Six threads per round, on one shared instance or one instance each, expect the same head: one appends."""
    writers, rounds = 6, 15
    signer = Signer.generate()
    base = Journal(tmp_path, signer, clock=CLOCK)
    instances = [base] * writers if shared else [Journal(tmp_path, signer, clock=CLOCK) for _ in range(writers)]
    lock = threading.Lock()
    for r in range(rounds):
        head = base.head()
        expect = head.seq if by_seq else head.digest
        barrier = threading.Barrier(writers)
        outcomes: list[str] = []

        def run(journal: Journal, n: int, r: int = r, expect: int | str = expect,
                barrier: threading.Barrier = barrier, outcomes: list[str] = outcomes) -> None:
            barrier.wait()
            try:
                journal.append(TYPE, f"w{n}", "0" * 64, {"phase": "note", "round": r, "writer": n},
                               expect_head=expect)
            except JournalHeadMismatch:
                outcome = "refused"
            else:
                outcome = "appended"
            with lock:
                outcomes.append(outcome)

        threads = [threading.Thread(target=run, args=(j, n)) for n, j in enumerate(instances)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        assert sorted(outcomes) == ["appended"] + ["refused"] * (writers - 1), outcomes
        assert base.head().seq == head.seq + 1
    report = verify_journal(tmp_path, [signer.public_pem()], base.checkpoint(), trust=WAIVED)
    assert (report["verdict"], report["records"]) == ("PASS", rounds), report["failures"]


def _racer(directory: str, pem: bytes, name: str, expect: Any, go: Any, out: Any) -> None:
    journal = Journal(directory, Signer.from_pem(pem), clock=CLOCK)
    go.wait()
    try:
        journal.append(TYPE, name, "0" * 64, {"phase": "note", "writer": name}, expect_head=expect)
    except JournalHeadMismatch as exc:
        out.put((name, "refused", exc.head.seq))
    else:
        out.put((name, "appended", None))


@pytest.mark.parametrize("expect", [0, GENESIS])
def test_four_processes_on_an_empty_journal_append_exactly_once(tmp_path: Path, expect: Any) -> None:
    ctx = multiprocessing.get_context("spawn")
    signer = Signer.generate()
    go, out = ctx.Event(), ctx.Queue()
    procs = [ctx.Process(target=_racer, args=(str(tmp_path), signer.private_pem(), f"p{n}", expect, go, out))
             for n in range(4)]
    for proc in procs:
        proc.start()
    go.set()
    results = [out.get(timeout=120) for _ in procs]
    for proc in procs:
        proc.join(timeout=60)
        assert proc.exitcode == 0
    assert sorted(r[1] for r in results) == ["appended", "refused", "refused", "refused"], results
    assert all(r[2] == 1 for r in results if r[1] == "refused")
    report = verify_journal(tmp_path, [signer.public_pem()], trust=WAIVED)
    assert report["records"] == 1 and not report["failures"], report


# == the signer report: both readers, labelled by construction ========================================================

_INADMISSIBLE = {"duplicate-member": b'{"predicate":{},"predicate":{}}', "not-utf8": b"\xff",
                 "non-finite": b'{"a":1e400}', "nested-5000": b"[" * 5000 + b"]" * 5000}


@pytest.mark.parametrize("payload", list(_INADMISSIBLE.values()), ids=list(_INADMISSIBLE))
def test_both_readers_refuse_a_signed_inadmissible_payload_alike_and_name_its_signer(tmp_path: Path,
                                                                                    payload: bytes) -> None:
    root = Signer.generate()
    line = json.dumps(sign_envelope(root, payload))
    (tmp_path / JOURNAL_FILE).write_text(line + "\n")
    report = verify_journal(tmp_path, [root.public_pem()], trust=WAIVED)
    verdict = check_signed_record(line, [root.public_pem()], [], WAIVED)
    assert [f for f in report["failures"] if f.startswith("line_1:jcs_refused:")] == report["failures"]
    assert len(verdict["problems"]) == 1 and verdict["problems"][0].startswith("jcs_refused:")
    assert report["failures"] == [f"line_1:{verdict['problems'][0]}"]
    assert report["signers"][0]["signer"] == verdict["signer"] is not None


def _cert_variant(root: Signer, certificate: dict[str, Any], **changes: Any) -> dict[str, Any]:
    body = {**certificate["body"], **changes}
    return {"body": body, "sig": _b64(root.sign(DELEGATION_DOMAIN + canonical(body)))}


class _World:
    def __init__(self) -> None:
        self.root, self.root2, self.outsider, self.stranger = (Signer.generate() for _ in range(4))
        self.session = delegate(self.root, RECORD, now=START)
        self.late = delegate(self.root, RECORD, now=START - timedelta(hours=2))  # accepted, window long past
        self.identity = delegate(self.root, IDENTITY, now=START)
        self.unpinned = delegate(self.stranger, RECORD, now=START)
        self.ambiguous = delegate(self.root, RECORD, now=START)
        self.ambiguous_twin = _cert_variant(self.root, self.ambiguous.certificate,
                                            notAfter=(START + timedelta(seconds=300)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.pins = [self.root.public_pem(), self.root2.public_pem()]


SIGNERS = ("root", "root2", "session", "late", "identity", "unpinned", "ambiguous", "outsider")
ACCEPTED = {"root": "root", "root2": "root2", "session": "root", "late": "root"}
PAYLOADS = ("statement", "nondict", "duplicate", "bad_at", "no_predicate")
PREFIXES = ("none", "outsider_claims_root", "not_a_dict", "garbage_sig")
FORMS = ("str", "bytes", "dict")


def _payload(kind: str) -> bytes:
    statement = {"_type": STATEMENT_TYPE, "predicate": {"at": AT, "phase": "note", "prev": GENESIS, "seq": 1},
                 "predicateType": TYPE, "subject": [{"digest": {"sha256": "0" * 64}, "name": "s"}]}
    if kind == "statement":
        return json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    if kind == "nondict":
        return b"[1, 2]"
    if kind == "duplicate":
        return b'{"predicate":{},"predicate":{}}'
    if kind == "bad_at":
        statement["predicate"]["at"] = "yesterday"
        return json.dumps(statement).encode()
    return json.dumps({"_type": STATEMENT_TYPE, "subject": []}).encode()


def test_both_readers_name_the_signer_the_line_was_built_with(tmp_path: Path) -> None:
    """Every (signer, payload, payloadType, junk signatures before the real one, extra refused certificate, input
    form): the journal and the per-record check name one signer; it is the constructed key exactly when that key is
    accepted and the type is in-toto; a named key really verifies a signature (checked here with cryptography); and an
    unnamed signer always comes with a failure."""
    w = _World()
    keys = {"root": w.root, "root2": w.root2, "session": w.session, "late": w.late, "identity": w.identity,
            "unpinned": w.unpinned, "ambiguous": w.ambiguous, "outsider": w.outsider}
    publics = {k.key_id: k.public for k in keys.values()}
    cases = 0
    for who, payload_kind, ptype, prefix, extra_refused, form in itertools.product(
            SIGNERS, PAYLOADS, (IN_TOTO_PAYLOAD_TYPE, "application/json"), PREFIXES, (False, True), FORMS):
        key = keys[who]
        payload = _payload(payload_kind)
        message = pae(ptype, payload)
        junk = {"none": [], "outsider_claims_root": [{"keyid": w.root.key_id, "sig": _b64(w.outsider.sign(message))}],
                "not_a_dict": ["sig"], "garbage_sig": [{"keyid": "", "sig": "@@"}]}[prefix]
        envelope = {"payload": _b64(payload), "payloadType": ptype,
                    "signatures": [*junk, {"keyid": "", "sig": _b64(key.sign(message))}]}
        certificates = [w.session.certificate, w.late.certificate]
        certificates += {"identity": [w.identity.certificate], "unpinned": [w.unpinned.certificate],
                         "ambiguous": [w.ambiguous.certificate, w.ambiguous_twin]}.get(who, [])
        if extra_refused:
            certificates.insert(0, w.unpinned.certificate if who != "unpinned" else w.identity.certificate)
        directory = tmp_path / str(cases)
        directory.mkdir()
        line = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        (directory / JOURNAL_FILE).write_text(line + "\n")
        (directory / KEYS_FILE).write_text("".join(json.dumps(c, sort_keys=True, separators=(",", ":")) + "\n"
                                                   for c in certificates))
        report = verify_journal(directory, w.pins, trust=WAIVED)
        given = {"str": line, "bytes": line.encode(), "dict": envelope}[form]
        verdict = check_signed_record(given, w.pins, certificates, WAIVED)
        named, per_record = report["signers"][0]["signer"], verdict["signer"]
        where = (who, payload_kind, ptype, prefix, extra_refused, form)
        assert named == per_record, where
        label = key.key_id if who in ACCEPTED and ptype == IN_TOTO_PAYLOAD_TYPE else None
        assert (named and named["keyId"]) == label, (where, named)
        if named is None:
            assert [f for f in report["failures"] if f.startswith("line_1:")], where
            assert verdict["problems"] and verdict["decision"] == "deny", where
        else:
            assert named["rootKeyId"] == keys[ACCEPTED[who]].key_id, where
            assert (named["delegation"] is None) == (who in ("root", "root2")), where
            verified = False
            for entry in envelope["signatures"]:
                try:
                    publics[named["keyId"]].verify(base64.b64decode(entry["sig"]), message)  # type: ignore[index]
                    verified = True
                except (InvalidSignature, TypeError, ValueError, KeyError):
                    continue
            assert verified, where
        cases += 1
    assert cases == len(SIGNERS) * len(PAYLOADS) * 2 * len(PREFIXES) * 2 * len(FORMS)


# == the shared vectors' named signers, re-verified outside the package ================================================

SHARED = Path(__file__).resolve().parents[1] / "vectors" / "shared"


def test_every_named_signer_of_the_shared_vectors_really_signed_its_record() -> None:
    named = unnamed = 0
    for name in ("authority.json", "exceptions.json", "authority_fuzz.json"):
        for case in json.loads((SHARED / name).read_text(encoding="utf-8")):
            signer = case["expected"]["signer"]
            pins = {}
            for pem in case["trust"]["recordSigners"]:
                public = load_pem_public_key(pem.encode())
                assert isinstance(public, Ed25519PublicKey)
                pins[_kid(public)] = public
            sessions: dict[str, list[tuple[Ed25519PublicKey, dict[str, Any]]]] = {}
            for cert in case["delegations"]:
                try:
                    session = Ed25519PublicKey.from_public_bytes(base64.b64decode(cert["body"]["sessionKey"]))
                except (KeyError, TypeError, ValueError):  # a malformed certificate certifies nobody
                    continue
                sessions.setdefault(_kid(session), []).append((session, cert))
            if signer is None:
                unnamed += 1
                assert case["expected"]["problems"], case["id"]
                continue
            named += 1
            record = case["record"]
            envelope = json.loads(record) if isinstance(record, str) else record
            assert envelope["payloadType"] == IN_TOTO_PAYLOAD_TYPE, case["id"]
            message = pae(envelope["payloadType"], base64.b64decode(envelope["payload"]))
            if signer["delegation"] is None:
                assert signer["keyId"] == signer["rootKeyId"] and signer["keyId"] in pins, case["id"]
                public = pins[signer["keyId"]]
            else:
                assert signer["rootKeyId"] in pins, case["id"]
                root = pins[signer["rootKeyId"]]
                good = []
                for session, cert in sessions.get(signer["keyId"], []):
                    try:
                        root.verify(base64.b64decode(cert["sig"]), DELEGATION_DOMAIN + canonical(cert["body"]))
                    except (InvalidSignature, KeyError, TypeError, ValueError):  # this root vouches for nobody here
                        continue
                    if cert["body"].get("rootKeyId") == signer["rootKeyId"]:
                        good.append(session)
                assert good, case["id"]
                public = good[0]
            ok = False
            for entry in envelope["signatures"]:
                try:
                    public.verify(base64.b64decode(entry["sig"]), message)
                    ok = True
                except (InvalidSignature, ValueError, TypeError, KeyError):
                    continue
            assert ok, case["id"]
    assert named + unnamed >= 600 and unnamed / (named + unnamed) <= 0.05, (named, unnamed)
