"""What the 0.13.0 readers check, the witness surface checks too: text that is not UTF-8 and a size that is no int.

A ``str`` holding a lone surrogate encodes to no octets, so every witness function that encodes caller text refuses it
with a registered code instead of letting ``UnicodeEncodeError`` past callers that catch ``NoteError``; a ``bool``
is never a tree size, index or timestamp; base64 is read by ``core.unb64``, the package's one rule.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from probity_records import witness as w
from probity_records.core import unb64

LONE = "\ud800"


def _code(call) -> str:
    with pytest.raises(w.NoteError) as info:
        call()
    return info.value.code


def _leaves(n: int) -> list[bytes]:
    return [w.leaf_hash(b"leaf %d" % i) for i in range(n)]


def test_text_with_a_lone_surrogate_is_a_coded_refusal_at_every_encode() -> None:
    key = Ed25519PrivateKey.generate()
    assert _code(lambda: w.note_key_id("a" + LONE, w.SIG_ED25519, bytes(32))) == "note_name_invalid"
    assert _code(lambda: w.log_signature("x" + LONE + "\n", "log", key)) == "note_malformed"
    assert _code(lambda: w.ecdsa_signature("x" + LONE + "\n", "log", ec.generate_private_key(ec.SECP256R1()))) \
        == "note_malformed"
    assert _code(lambda: w.cosignature_message(1, "x" + LONE + "\n")) == "note_malformed"
    assert _code(lambda: w.subtree_message("w" + LONE, 0, "log", 0, 1, bytes(32))) == "cosignature_input_range"
    assert _code(lambda: w.subtree_message("w", 0, "log" + LONE, 0, 1, bytes(32))) == "cosignature_input_range"
    assert _code(lambda: w.parse_note("x" + LONE + "\n\n— a b\n")) == "note_malformed"
    assert _code(lambda: w.parse_checkpoint("log" + LONE + "\n1\n" + "A" * 43 + "=\n")) == "checkpoint_malformed"
    assert _code(lambda: w.parse_policy("log a" + LONE + "\n")) == "policy_control_character"
    assert not w.valid_name("a" + LONE) and not w.valid_key_name("a" + LONE)


def test_a_line_over_text_with_a_lone_surrogate_does_not_verify_and_raises_only_coded() -> None:
    key = Ed25519PrivateKey.generate()
    vk = w.VerifierKey.ed25519("log", key.public_key())
    line = w.log_signature("log\n1\n" + "A" * 43 + "=\n", "log", key)
    assert _code(lambda: w.verify_line(vk, "log" + LONE + "\n1\n" + "A" * 43 + "=\n", line)) in {
        "note_malformed", "checkpoint_malformed"}


def test_a_bool_is_no_size_index_or_timestamp() -> None:
    leaves = _leaves(2)
    head = w.root(leaves)
    proof = w.inclusion_proof(1, leaves)
    assert w.verify_inclusion(1, 2, leaves[1], proof, head)
    assert not w.verify_inclusion(True, 2, leaves[1], proof, head)
    assert not w.verify_inclusion(1, 2.0, leaves[1], proof, head)  # type: ignore[arg-type]
    assert not w.verify_consistency(True, 2, w.root(leaves[:1]), head, [leaves[1]])
    assert w.verify_consistency(1, 2, w.root(leaves[:1]), head, [leaves[1]])
    assert not w.valid_subtree(False, True) and w.valid_subtree(0, 1)
    assert not w.verify_subtree_consistency([], True, leaves[0], 0, 1, leaves[0])
    assert not w.verify_subtree_consistency([], 1, leaves[0], 0, "1", leaves[0])  # type: ignore[arg-type]
    assert _code(lambda: w.cosignature_message(True, "x\n")) == "cosignature_timestamp_range"


def test_one_inclusion_proof_refuses_an_index_outside_the_tree() -> None:
    assert w.inclusion_proof(0, _leaves(1)) == []
    assert _code(lambda: w.inclusion_proof(1, _leaves(1))) == "proof_inclusion_invalid"
    assert _code(lambda: w.inclusion_proof(-1, _leaves(3))) == "proof_inclusion_invalid"


@pytest.mark.parametrize("text", ["AAAA", "AA==", "AB==", "AAA", "A===", "!!!!", "", "AAAA\n", " AAAA"])
def test_base64_is_read_by_the_package_rule_and_the_code_says_why(text: str) -> None:
    try:
        expected = unb64(text)
    except ValueError:
        expected = None
    if expected is not None:
        assert w.b64decode_canonical(text) == expected
    else:
        assert _code(lambda: w.b64decode_canonical(text)) in {"note_base64_invalid", "note_base64_noncanonical"}
    assert _code(lambda: w.b64decode_canonical(b"AAAA")) == "note_base64_invalid"  # type: ignore[arg-type]
    assert _code(lambda: w.b64decode_canonical("AB==")) == "note_base64_noncanonical"
    assert _code(lambda: w.b64decode_canonical("!!!!")) == "note_base64_invalid"
