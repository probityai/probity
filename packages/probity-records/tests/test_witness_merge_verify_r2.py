"""Verifier r2 attack tests for #478 (2923967906..d812c378), judged against the round 1 rulings B1 to B5.

Each test names the ruling it attacks. All are expected to pass at d812c378 except the one marked SPEC: it pins the
narrowing this verifier recommends for the status file's RULING NEEDED (sign-subtree and extension lines) and fails
while the witness refuses a reference checkpoint it cosigned itself.
"""

from __future__ import annotations

import base64
import enum
import hashlib
import http.client
import socket
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
from probity_records import core
from probity_records import witness as w

ORIGIN = "example.com/log"
NOW = 1_800_000_000
LEAVES = [w.leaf_hash(b"%d" % i) for i in range(13)]
EXT = ("attacker-extension",)
OHASH = hashlib.sha256(ORIGIN.encode()).hexdigest()


class _Clock:
    def now(self) -> int:
        return NOW * w.NS_PER_S


def _cp(n: int = 13, extensions: tuple[str, ...] = ()) -> w.Checkpoint:
    return w.Checkpoint(ORIGIN, n, w.root(LEAVES[:n]), extensions)


def _code(fn) -> str:
    try:
        fn()
    except (w.NoteError, w.WitnessRefused) as exc:
        return exc.code
    return "accepted"


def _mldsa_witness(tmp_path: Path, log_keys: list[w.VerifierKey]) -> tuple[w.Witness, MLDSA44PrivateKey,
                                                                           Ed25519PrivateKey]:
    wml, wed = MLDSA44PrivateKey.generate(), Ed25519PrivateKey.generate()
    svc = w.Witness("witness.example/w1", wml, {ORIGIN: log_keys}, tmp_path, clock=_Clock(), more_keys=(wed,))
    return svc, wml, wed


# ---- B4 at add-checkpoint: every input family that could stand a covering line beside the extension lines ----------
def test_b4_a_log_with_two_keys_whose_ed25519_line_is_dropped_is_refused(tmp_path: Path) -> None:
    """The log pins Ed25519 and ML-DSA-44. The attacker keeps the real ML-DSA-44 line (which never signed extension
    lines), drops the Ed25519 line and appends an extension: the witness must refuse and serve nothing."""
    ed, ml = Ed25519PrivateKey.generate(), MLDSA44PrivateKey.generate()
    svc, _, _ = _mldsa_witness(tmp_path, [w.VerifierKey.ed25519(ORIGIN, ed.public_key()),
                                          w.VerifierKey.mldsa44(ORIGIN, ml.public_key())])
    line = w.cosign_mldsa(_cp().text(), ORIGIN, ml, NOW)
    note = w.Note(_cp(extensions=EXT).text(), (line,)).encode()
    with pytest.raises(w.WitnessRefused) as exc:
        svc.add_checkpoint(w.encode_add_checkpoint(0, [], note))
    assert (exc.value.status, exc.value.code) == (403, "witness_extensions_unsigned")
    assert svc.latest_checkpoint(OHASH) is None


def test_b4_the_witness_own_ed25519_cosignature_never_stands_in_for_the_log(tmp_path: Path) -> None:
    """A whole-text 0x04 line from the witness's own key, placed beside the log's ML-DSA-44 line, is no log line: the
    witness trusts only its log keys, so it still refuses."""
    ml = MLDSA44PrivateKey.generate()
    svc, _, wed = _mldsa_witness(tmp_path, [w.VerifierKey.mldsa44(ORIGIN, ml.public_key())])
    text = _cp(extensions=EXT).text()
    lines = (w.cosign_mldsa(_cp().text(), ORIGIN, ml, NOW), w.cosign(text, svc.name, wed, NOW))
    assert _code(lambda: svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.Note(text, lines).encode()))) \
        == "witness_extensions_unsigned"
    assert svc.latest_checkpoint(OHASH) is None


def test_b4_an_ed25519_log_line_over_bare_text_does_not_cover_appended_extensions(tmp_path: Path) -> None:
    ed = Ed25519PrivateKey.generate()
    svc, _, _ = _mldsa_witness(tmp_path, [w.VerifierKey.ed25519(ORIGIN, ed.public_key())])
    line = w.log_signature(_cp().text(), ORIGIN, ed)
    note = w.Note(_cp(extensions=EXT).text(), (line,)).encode()
    with pytest.raises(w.WitnessRefused) as exc:
        svc.add_checkpoint(w.encode_add_checkpoint(0, [], note))
    assert (exc.value.status, exc.value.code) == (403, "witness_log_signature_invalid")
    assert svc.latest_checkpoint(OHASH) is None


def test_b4_an_rfc6962_log_with_extension_lines_is_refused(tmp_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    svc, _, _ = _mldsa_witness(tmp_path, [w.VerifierKey.rfc6962(ORIGIN, key.public_key())])
    line = w.rfc6962_signature(_cp(), key, NOW * 1000)
    note = w.Note(_cp(extensions=EXT).text(), (line,)).encode()
    with pytest.raises(w.WitnessRefused) as exc:
        svc.add_checkpoint(w.encode_add_checkpoint(0, [], note))
    assert exc.value.status == 403
    assert svc.latest_checkpoint(OHASH) is None
    svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.Note(_cp().text(), (line,)).encode()))  # the control
    assert svc.latest_checkpoint(OHASH) is not None


def test_b4_a_refusal_leaves_the_served_checkpoint_and_the_state_where_they_were(tmp_path: Path) -> None:
    ml = MLDSA44PrivateKey.generate()
    svc, _, _ = _mldsa_witness(tmp_path, [w.VerifierKey.mldsa44(ORIGIN, ml.public_key())])
    five = _cp(5)
    svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.Note(five.text(), (w.cosign_mldsa(five.text(), ORIGIN, ml,
                                                                                             NOW),)).encode()))
    before = svc.latest_checkpoint(OHASH)
    attack = w.Note(_cp(extensions=EXT).text(), (w.cosign_mldsa(_cp().text(), ORIGIN, ml, NOW),)).encode()
    assert _code(lambda: svc.add_checkpoint(w.encode_add_checkpoint(5, w.consistency_proof(5, LEAVES), attack))) \
        == "witness_extensions_unsigned"
    assert svc.latest_checkpoint(OHASH) == before
    again = w.Witness(svc.name, svc.key, svc.logs, tmp_path, clock=_Clock(), more_keys=svc.more_keys)
    assert again.latest_checkpoint(OHASH) == before


@pytest.mark.parametrize("pin", ["cosignature_v1"])
def test_b4_a_cosigner_type_pinned_among_good_log_keys_is_refused(tmp_path: Path, pin: str) -> None:
    """d812c378: one 0x04 key anywhere in a log's pins refuses the witness, even beside a good log key and under a
    second origin."""
    good = w.VerifierKey.ed25519(ORIGIN, Ed25519PrivateKey.generate().public_key())
    bad = getattr(w.VerifierKey, pin)("other.example/log", Ed25519PrivateKey.generate().public_key())
    with pytest.raises(w.NoteError) as exc:
        w.Witness("witness.example/w1", MLDSA44PrivateKey.generate(), {ORIGIN: [good], "other.example/log": [good, bad]},
                  clock=_Clock())
    assert exc.value.code == "policy_key_type"


def test_b4_the_server_answers_403_with_the_registered_code_and_serves_nothing(tmp_path: Path) -> None:
    ml = MLDSA44PrivateKey.generate()
    svc, _, _ = _mldsa_witness(tmp_path, [w.VerifierKey.mldsa44(ORIGIN, ml.public_key())])
    server = w.serve_witness(svc)
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        note = w.Note(_cp(extensions=EXT).text(), (w.cosign_mldsa(_cp().text(), ORIGIN, ml, NOW),)).encode()
        with pytest.raises(w.WitnessRefused) as exc:
            w.add_checkpoint(url, w.encode_add_checkpoint(0, [], note))
        assert exc.value.status == 403 and "witness_extensions_unsigned" in str(exc.value)
        with pytest.raises(w.WitnessRefused) as got:
            w.fetch_checkpoint(url, ORIGIN)
        assert got.value.status == 404
    finally:
        server.shutdown()
        server.server_close()


# ---- B4 in the verifiers -------------------------------------------------------------------------------------------
def test_b4_verify_note_never_counts_a_witness_cosignature_as_the_log_covering_extensions() -> None:
    """A policy witness's 0x04 line signs the whole text, but it is a witness line, not the log's: an ML-DSA-44 log
    with extension lines stays refused however many witnesses cosigned."""
    ml, wed = MLDSA44PrivateKey.generate(), Ed25519PrivateKey.generate()
    wvk = w.VerifierKey.cosignature_v1("witness.example/w1", wed.public_key())
    policy = w.parse_policy(f"log {w.VerifierKey.mldsa44(ORIGIN, ml.public_key()).encode()}\n"
                            f"witness w1 {wvk.encode()}\nquorum w1\n")
    text = _cp(extensions=EXT).text()
    lines = (w.cosign_mldsa(_cp().text(), ORIGIN, ml, NOW), w.cosign(text, wvk.name, wed, NOW))
    assert _code(lambda: w.verify_note(w.Note(text, lines).encode(), policy)) == "checkpoint_extensions_unsigned"


def test_b4_open_note_counts_only_lines_from_keys_it_was_given() -> None:
    ml, stranger = MLDSA44PrivateKey.generate(), Ed25519PrivateKey.generate()
    vk = w.VerifierKey.mldsa44("w", ml.public_key())
    text = _cp(extensions=EXT).text()
    lines = (w.cosign_mldsa(_cp().text(), "w", ml, NOW), w.log_signature(text, ORIGIN, stranger))
    assert _code(lambda: w.open_note(w.Note(text, lines).encode(), [vk])) == "checkpoint_extensions_unsigned"
    sv = w.VerifierKey.ed25519(ORIGIN, stranger.public_key())
    assert w.open_note(w.Note(text, lines).encode(), [vk, sv]).text == text


def test_b4_open_note_still_opens_a_plain_note_an_ed25519_key_signed() -> None:
    """The new branch parses a checkpoint only when every verified line is 0x05 or 0x06; a plain signed note that is
    no checkpoint still opens."""
    ed = Ed25519PrivateKey.generate()
    vk = w.VerifierKey.ed25519("signer.example", ed.public_key())
    text = "hello\n"
    assert w.open_note(w.Note(text, (w.log_signature(text, vk.name, ed),)).encode(), [vk]).text == text


# ---- The RULING NEEDED: sign-subtree and a reference checkpoint with extension lines --------------------------------
def test_spec_sign_subtree_signs_for_a_reference_it_cosigned_itself(tmp_path: Path) -> None:
    """SPEC (c2sp.org/tlog-witness, sign-subtree): "If the request is valid, the consistency proof verifies, and the
    checkpoint is validly signed by the witness, the witness MUST respond with a 200". The witness accepted this
    checkpoint at add-checkpoint (its Ed25519 log line signs the extension lines) and cosigned it with ML-DSA-44,
    whose line ignores extension lines by definition (c2sp.org/tlog-checkpoint). The subtree cosignature it is asked
    for signs only origin, start, end and the subtree hash, so no extension text is signed or served. Refusing it is
    a fail-closed breach of the spec on the witness's own output."""
    log = Ed25519PrivateKey.generate()
    svc, wml, _ = _mldsa_witness(tmp_path, [w.VerifierKey.ed25519(ORIGIN, log.public_key())])
    cp = _cp(extensions=EXT)
    response = svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.sign_checkpoint(cp, log)))
    cosig = next(s for s in w.parse_note("x\n\n" + response).sigs if len(s.sig) > 72)
    sub, proof = w.subtree_hash(LEAVES, 8, 13), w.subtree_consistency_proof(8, 13, LEAVES)
    out = svc.sign_subtree(w.encode_sign_subtree(8, 13, sub, proof, w.Note(cp.text(), (cosig,)).encode()))
    assert w.verify_subtree_cosignature(w.VerifierKey.mldsa44(svc.name, wml.public_key()), ORIGIN, 8, 13, sub,
                                        base64.b64decode(out))


# ---- B1: one base64 rule, the same classification as the two-decoder code it replaced -------------------------------
def _old_code(text: object) -> str:
    """2923967906's b64decode_canonical, verbatim in logic: unb64, then a second decoder to name the reason."""
    import binascii

    try:
        core.unb64(text)
        return "accepted"
    except ValueError:
        try:
            if not isinstance(text, str):
                raise TypeError("base64 text is a str") from None
            base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError, TypeError):
            return "note_base64_invalid"
        return "note_base64_noncanonical"


def _sweep() -> list[object]:
    alphabet = ["A", "B", "Q", "/", "+", "=", "!", " ", "\n", "-", "_", "é", "\ud800"]
    out: list[object] = [None, b"AAAA", 7, bytearray(b"AA=="), "", "AAAA" * 64 + "AB=="]
    for a in alphabet:
        for b in alphabet:
            out += [a + b, "AA" + a + b, a + "A==" + b, "AAA" + a, a + b + "==", "QUJD" + a + b + "=="]
    return out


def test_b1_the_new_classification_equals_the_old_one_on_a_broad_sweep() -> None:
    differ = [(t, _old_code(t), _code(lambda t=t: w.b64decode_canonical(t))) for t in _sweep()]  # type: ignore[arg-type]
    differ = [d for d in differ if d[1] != d[2]]
    assert differ == []


def test_b1_noncanonical_is_raised_only_after_a_successful_decode() -> None:
    for t in _sweep():
        try:
            core.unb64(t)
        except core.NoncanonicalBase64:
            assert isinstance(t, str) and base64.b64decode(t, validate=True) is not None
        except ValueError:
            pass


# ---- B2: the reader-text grammar, beyond the writer's cases ------------------------------------------------------
@pytest.mark.parametrize("body", ["7\r\n", "+7\n", "-0\n", "٣\n", "7\n7\n", "\n", "99999999999999999999\n",
                                  "9223372036854775808\n", "7\x00\n", 7, b"7\n"])
def test_b2_a_size_line_outside_the_grammar_is_refused(body: object) -> None:
    assert _code(lambda: w._size_line(body, "witness size")) == "note_decimal_invalid"  # type: ignore[arg-type]


def test_b2_the_feed_proves_from_the_size_a_409_names(tmp_path: Path) -> None:
    calls: list[str] = []

    def poster(_url: str, body: str) -> str:
        calls.append(body.split("\n", 1)[0])
        if len(calls) == 1:
            raise w.WitnessRefused(409, "witness_old_size_mismatch", "3\n")
        return "ok"

    feed = w.Feed(types.SimpleNamespace(directory=tmp_path), ORIGIN, directory=tmp_path / "feed", poster=poster)
    wkey = w.VerifierKey.cosignature_v1("witness.example/w1", Ed25519PrivateKey.generate().public_key())
    assert feed._cosign("u", wkey, "note", LEAVES) == "ok"
    assert calls == ["old 0", "old 3"]
    assert feed._state(wkey).read_text() == f"{len(LEAVES)}\n"
    assert feed._cosign("u", wkey, "note", LEAVES) == "ok" and calls[-1] == "old 13"  # reads its own state back


@pytest.mark.parametrize("body", [" 3\n", "3", "3\r\n", "03\n"])
def test_b2_the_feed_refuses_a_409_body_outside_the_grammar(tmp_path: Path, body: str) -> None:
    def poster(_url: str, _body: str) -> str:
        raise w.WitnessRefused(409, "witness_old_size_mismatch", body)

    feed = w.Feed(types.SimpleNamespace(directory=tmp_path), ORIGIN, directory=tmp_path / "feed", poster=poster)
    wkey = w.VerifierKey.cosignature_v1("witness.example/w1", Ed25519PrivateKey.generate().public_key())
    assert _code(lambda: feed._cosign("u", wkey, "note", LEAVES)) == "note_decimal_invalid"
    assert not feed._state(wkey).exists()


class _Size(enum.IntEnum):
    THREE = 3


@pytest.mark.parametrize("size", [False, _Size.THREE, -0.0])
def test_b2_a_checkpoint_writes_no_size_that_is_not_exactly_an_int(size: object) -> None:
    assert _code(lambda: w.Checkpoint("log", size, bytes(32)).text()) == "checkpoint_malformed"  # type: ignore[arg-type]


def _raw_post(port: int, length: str, body: bytes) -> int:
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(b"POST /add-checkpoint HTTP/1.1\r\nHost: x\r\nContent-Length: " + length.encode("latin-1")
                  + b"\r\nConnection: close\r\n\r\n" + body)
        resp = http.client.HTTPResponse(s)
        resp.begin()
        return resp.status


@pytest.mark.parametrize("length,status", [("{n}", 200), ("{n}\t", 200), ("+{n}", 400), ("0{n}", 400),
                                           ("\xb2", 400)])
def test_b2_content_length_is_read_by_its_grammar(tmp_path: Path, length: str, status: int) -> None:
    log = Ed25519PrivateKey.generate()
    svc, _, _ = _mldsa_witness(tmp_path, [w.VerifierKey.ed25519(ORIGIN, log.public_key())])
    body = w.encode_add_checkpoint(0, [], w.sign_checkpoint(_cp(), log)).encode()
    server = w.serve_witness(svc)
    try:
        assert _raw_post(server.server_address[1], length.format(n=len(body)), body) == status
    finally:
        server.shutdown()
        server.server_close()


# ---- L-B: state and checkpoint files are read as written, with no universal-newline translation ---------------------

@pytest.mark.parametrize("raw", [b"7\r\n", b"7\r", b"7\n\n"])
def test_lb_the_feed_reads_its_state_file_raw(tmp_path: Path, raw: bytes) -> None:
    def poster(_url: str, _body: str) -> str:
        return "ok"

    feed = w.Feed(types.SimpleNamespace(directory=tmp_path), ORIGIN, directory=tmp_path / "feed", poster=poster)
    wkey = w.VerifierKey.cosignature_v1("witness.example/w1", Ed25519PrivateKey.generate().public_key())
    feed._state(wkey).write_bytes(raw)
    assert _code(lambda: feed._cosign("u", wkey, "note", LEAVES)) == "note_decimal_invalid"


def test_lb_a_stored_checkpoint_with_a_cr_is_not_translated(tmp_path: Path) -> None:
    svc, _wml, _wed = _mldsa_witness(tmp_path, [])
    note = w.sign_checkpoint(_cp(), Ed25519PrivateKey.generate())
    (tmp_path / (OHASH + ".checkpoint")).write_bytes(note.replace("\n", "\r\n").encode())
    with pytest.raises(w.WitnessRefused) as exc:
        w.Witness("witness.example/w1", MLDSA44PrivateKey.generate(), {ORIGIN: []}, tmp_path, clock=_Clock())
    assert exc.value.code == "witness_state_unreadable"
    assert svc.latest_checkpoint(OHASH) == note.replace("\n", "\r\n")
