"""Verifier r1 attack tests for #478 at 2923967906. Each fails on that head; a repair makes each pass.

The other three failing tests are main's own, already in the tree: tests/test_base64_readers.py,
tests/test_reader_text.py, tests/test_private_jwk_members.py. The verifier's fourth case, which pinned the 0.13.0
keyword ``tree_root`` of ``verify_inclusion``, is dropped: 0.14.0 renames it ``root_hash`` with no alias, and the
CHANGELOG names the rename.
"""

from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey
from probity_records import witness as w

NOW = 1_700_000_000


class _Clock:
    def now(self) -> int:
        return NOW * w.NS_PER_S


@pytest.mark.parametrize("extension", ["attacker-extension\n", "a\nb\n"])
def test_the_witness_never_cosigns_extension_lines_no_verified_log_line_covers(tmp_path, extension: str) -> None:
    """An ML-DSA-44 log line signs only origin, size and root; extension text beside it is unauthenticated, so the
    witness refuses the checkpoint (verify_note refuses it with checkpoint_extensions_unsigned) and serves nothing."""
    log_key = MLDSA44PrivateKey.generate()
    log_vk = w.VerifierKey.mldsa44("log", log_key.public_key())
    svc = w.Witness("witness", Ed25519PrivateKey.generate(), {"log": [log_vk]}, clock=_Clock(), state_dir=tmp_path)
    cp = w.Checkpoint("log", 1, w.leaf_hash(b"entry"))
    line = w.cosign_mldsa(cp.text(), "log", log_key, NOW)
    note = w.Note(cp.text() + extension, (line,)).encode()
    with pytest.raises(w.WitnessRefused):
        svc.add_checkpoint(w.encode_add_checkpoint(0, [], note))
    assert svc.latest_checkpoint(hashlib.sha256(b"log").hexdigest()) is None

