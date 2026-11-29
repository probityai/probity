"""One rule for checkpoint extension lines, at every place a checkpoint is accepted.

c2sp.org/tlog-checkpoint: an ML-DSA-44 line signs only origin, size and root, and an RFC 6962 line signs a tree head,
so the extension lines beside them are text no key authenticated. ``require_extensions_signed`` accepts extension
lines only beside a verified 0x01, 0x02 or 0x04 line. ``verify_note`` and ``open_note`` refuse otherwise, and the
witness refuses both ``add-checkpoint`` and ``sign-subtree``: a witness that took the lines would cosign them with its
Ed25519 key, which signs the whole text, and serve them to monitors as checked. Each refusal is pinned beside its
control, the same checkpoint with the covering line, which passes.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
from probity_records import witness as w

ORIGIN = "example.com/log"
NOW = 1_800_000_000
LEAVES = [w.leaf_hash(b"%d" % i) for i in range(13)]
EXT = ("ext one", "ext-two")


class _Clock:
    def now(self) -> int:
        return NOW * w.NS_PER_S


def _cp(extensions: tuple[str, ...] = EXT) -> w.Checkpoint:
    return w.Checkpoint(ORIGIN, len(LEAVES), w.root(LEAVES), extensions)


def _witness(tmp_path: Path, log_keys: list[w.VerifierKey]) -> tuple[w.Witness, MLDSA44PrivateKey]:
    wml = MLDSA44PrivateKey.generate()
    svc = w.Witness("witness.example/w1", wml, {ORIGIN: log_keys}, tmp_path, clock=_Clock(),
                    more_keys=(Ed25519PrivateKey.generate(),))
    return svc, wml


def _served(svc: w.Witness) -> str | None:
    return svc.latest_checkpoint(hashlib.sha256(ORIGIN.encode()).hexdigest())


def test_the_rule_reads_the_types_of_the_verified_lines() -> None:
    w.require_extensions_signed(_cp(()), ())
    for covering in (w.SIG_ED25519, w.SIG_ECDSA, w.SIG_COSIGNATURE_V1):
        w.require_extensions_signed(_cp(), (w.SIG_MLDSA44, covering))
    for bare in ((), (w.SIG_MLDSA44,), (w.SIG_RFC6962,), (w.SIG_MLDSA44, w.SIG_RFC6962)):
        with pytest.raises(w.NoteError) as exc:
            w.require_extensions_signed(_cp(), bare)
        assert exc.value.code == "checkpoint_extensions_unsigned"


def test_the_witness_cosigns_extensions_an_ed25519_log_line_signs(tmp_path: Path) -> None:
    log = Ed25519PrivateKey.generate()
    svc, _ = _witness(tmp_path, [w.VerifierKey.ed25519(ORIGIN, log.public_key())])
    svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.sign_checkpoint(_cp(), log)))
    served = _served(svc)
    assert served is not None and w.parse_checkpoint(w.parse_note(served).text).extensions == EXT


def test_the_witness_cosigns_extensions_an_ecdsa_log_line_signs(tmp_path: Path) -> None:
    log = ec.generate_private_key(ec.SECP256R1())
    svc, _ = _witness(tmp_path, [w.VerifierKey.ecdsa(ORIGIN, log.public_key())])
    text = _cp().text()
    svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.Note(text, (w.ecdsa_signature(text, ORIGIN, log),)).encode()))
    assert _served(svc) is not None


@pytest.mark.parametrize("extensions", [("attacker-extension",), ("a", "b"), EXT])
def test_the_witness_refuses_extensions_beside_only_an_mldsa_log_line(tmp_path: Path,
                                                                      extensions: tuple[str, ...]) -> None:
    log = MLDSA44PrivateKey.generate()
    svc, _ = _witness(tmp_path, [w.VerifierKey.mldsa44(ORIGIN, log.public_key())])
    bare = _cp(())
    line = w.cosign_mldsa(bare.text(), ORIGIN, log, NOW)
    with pytest.raises(w.WitnessRefused) as exc:
        svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.Note(_cp(extensions).text(), (line,)).encode()))
    assert (exc.value.status, exc.value.code) == (403, "witness_extensions_unsigned")
    assert _served(svc) is None
    svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.Note(bare.text(), (line,)).encode()))  # the control
    assert _served(svc) is not None


def test_an_untrusted_ed25519_line_does_not_cover_extensions_for_an_mldsa_log(tmp_path: Path) -> None:
    """A line from a key the witness does not trust signs nothing the witness can rely on, even when its type would
    cover the extension lines: only the verified trusted lines count."""
    log, stranger = MLDSA44PrivateKey.generate(), Ed25519PrivateKey.generate()
    svc, _ = _witness(tmp_path, [w.VerifierKey.mldsa44(ORIGIN, log.public_key())])
    text = _cp().text()
    lines = (w.cosign_mldsa(_cp(()).text(), ORIGIN, log, NOW), w.log_signature(text, ORIGIN, stranger))
    with pytest.raises(w.WitnessRefused) as exc:
        svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.Note(text, lines).encode()))
    assert exc.value.code == "witness_extensions_unsigned" and _served(svc) is None


def test_sign_subtree_refuses_a_reference_whose_extensions_its_mldsa_line_never_signed(tmp_path: Path) -> None:
    log = Ed25519PrivateKey.generate()
    svc, wml = _witness(tmp_path, [w.VerifierKey.ed25519(ORIGIN, log.public_key())])
    response = svc.add_checkpoint(w.encode_add_checkpoint(0, [], w.sign_checkpoint(_cp(), log)))
    cosig = next(s for s in w.parse_note("x\n\n" + response).sigs if len(s.sig) > 72)
    sub = w.subtree_hash(LEAVES, 8, 13)
    proof = w.subtree_consistency_proof(8, 13, LEAVES)
    with pytest.raises(w.WitnessRefused) as exc:
        svc.sign_subtree(w.encode_sign_subtree(8, 13, sub, proof, w.Note(_cp().text(), (cosig,)).encode()))
    assert (exc.value.status, exc.value.code) == (403, "witness_extensions_unsigned")
    sig = base64.b64decode(svc.sign_subtree(w.encode_sign_subtree(8, 13, sub, proof,
                                                                   w.Note(_cp(()).text(), (cosig,)).encode())))
    assert w.verify_subtree_cosignature(w.VerifierKey.mldsa44(svc.name, wml.public_key()), ORIGIN, 8, 13, sub, sig)


def test_open_note_refuses_extensions_only_an_mldsa_line_stands_beside() -> None:
    key = MLDSA44PrivateKey.generate()
    vk = w.VerifierKey.mldsa44("w", key.public_key())
    line = w.cosign_mldsa(_cp(()).text(), "w", key, NOW)
    assert w.open_note(w.Note(_cp(()).text(), (line,)).encode(), [vk]).text == _cp(()).text()
    with pytest.raises(w.NoteError) as exc:
        w.open_note(w.Note(_cp().text(), (line,)).encode(), [vk])
    assert exc.value.code == "checkpoint_extensions_unsigned"
    ed = Ed25519PrivateKey.generate()
    ed_vk = w.VerifierKey.cosignature_v1("w2", ed.public_key())
    both = (line, w.cosign(_cp().text(), "w2", ed, NOW))
    assert w.open_note(w.Note(_cp().text(), both).encode(), [vk, ed_vk]).text == _cp().text()


def test_verify_note_keeps_the_rule_for_log_lines() -> None:
    log = MLDSA44PrivateKey.generate()
    policy = w.parse_policy(f"log {w.VerifierKey.mldsa44(ORIGIN, log.public_key()).encode()}\nquorum none\n")
    line = w.cosign_mldsa(_cp(()).text(), ORIGIN, log, NOW)
    assert w.verify_note(w.Note(_cp(()).text(), (line,)).encode(), policy).checkpoint == _cp(())
    with pytest.raises(w.NoteError) as exc:
        w.verify_note(w.Note(_cp().text(), (line,)).encode(), policy)
    assert exc.value.code == "checkpoint_extensions_unsigned"


def test_a_witness_pins_only_log_types_as_log_keys(tmp_path: Path) -> None:
    cosigner = w.VerifierKey.cosignature_v1(ORIGIN, Ed25519PrivateKey.generate().public_key())
    with pytest.raises(w.NoteError) as exc:
        _witness(tmp_path, [cosigner])
    assert exc.value.code == "policy_key_type"
