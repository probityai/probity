"""This package's copy of the identifier host rule is the agent-evidence-verify module, byte for byte.

The package does not depend on agent-evidence-verify at a release that carries the module, so it
ships its own copy; this test keeps the two from drifting apart.
"""

from pathlib import Path

import probity_records.identifiers as copy
from probity_records.records import TOOL_CALL_RECORD

SOURCE = (
    Path(__file__).resolve().parents[2]
    / "agent-evidence-verify"
    / "src"
    / "agent_evidence_verify"
    / "identifiers.py"
)


def test_the_copy_is_the_source_file():
    assert Path(copy.__file__).read_bytes() == SOURCE.read_bytes()


def test_the_copy_recognises_both_hosts():
    old = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/uncertain-effect"
    new = "https://probityai.org/agent-evidence-vectors/predicate/v1/uncertain-effect"
    assert copy.canonical_identifier(new) == old
    assert copy.same_identifier(old, new)
    assert not copy.same_identifier(
        "http://probityai.org/agent-evidence-vectors/predicate/v1/uncertain-effect", old
    )


def test_the_copy_is_false_when_either_side_is_not_text_even_for_two_equal_values():
    for value in (None, 7, True, ["x"], {"a": TOOL_CALL_RECORD}):
        assert not copy.same_identifier(value, TOOL_CALL_RECORD)
        assert not copy.same_identifier(TOOL_CALL_RECORD, value)
        assert not copy.same_identifier(value, value)
