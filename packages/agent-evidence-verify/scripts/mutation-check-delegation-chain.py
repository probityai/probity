"""Break each guard of delegation_chain_binding in a copy of the source; its named test must fail.

Each mutation replaces exact snippets (each must occur once) in a copy of src/ and runs one test, the mutation's
named killer, against that copy. The mutation counts as killed only when that one test fails (pytest exit 1). Every
killer must first pass on the unmutated copy, or the script exits 2 without a result. A mutation its killer survives
is a guard nothing checks, and the script exits 1 naming it. What is protected is the decision and the refusal (a
CaseError against a verdict), never message text.

    python scripts/mutation-check-delegation-chain.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/agent_evidence_verify/adapters/delegation_chain_binding.py"
TESTS = "tests/test_delegation_chain_binding.py"
MEMBER = "test_every_member_decides_as_declared[{}]"
REFUSE = "test_every_malformed_member_is_refused_without_a_verdict[{}]"

#: (name, killer test id, [(old, new), ...])
MUTATIONS: list[tuple[str, str, list[tuple[str, str]]]] = [
    # Binding: the parent is the object whose fingerprint the child names.
    ("any-candidate-binds", "test_the_widened_copy_is_never_supported",
     [("        if digest == named:\n", "        if True:\n")]),
    ("first-object-per-uid", MEMBER.format("widened-copy-beside-the-real-parent"),
     [("pool.setdefault(delegation[\"uid\"], {}).setdefault(serialize(delegation), delegation)",
       "pool.setdefault(delegation[\"uid\"], {serialize(delegation): delegation})")]),
    ("unbound-hop-passes", MEMBER.format("parent-unbound"),
     [('        return {**check, "status": "unavailable", "reason": "parent_unbound"}, None\n',
       '        return {**check, "status": "pass"}, None\n')]),
    ("absent-parent-passes", MEMBER.format("parent-absent"),
     [('return {**check, "status": "unavailable", "reason": "parent_absent"}, None',
       'return {**check, "status": "pass"}, None')]),
    # The fingerprint input and the identity domain.
    ("datetime-siblings-covered", MEMBER.format("datetime-siblings-outside-the-fingerprint"),
     [('DATETIME_SIBLINGS = ("created_time_dt", "expiration_time_dt")', "DATETIME_SIBLINGS = ()")]),
    ("all-of-parent-dropped", MEMBER.format("bound-chain"),
     [("if name not in DATETIME_SIBLINGS}", 'if name in ("uid", "scopes")}')]),
    ("float-admitted", MEMBER.format("parent-outside-the-identity-domain"),
     [('    if isinstance(value, float):\n        raise OutOfDomain("float")\n',
       '    if isinstance(value, float):\n        return\n')]),
    ("integer-range-open", "test_the_fingerprint_refuses_what_the_identity_digests_refuse[PD7]",
     [("        if not -MAX_SAFE_INT <= value <= MAX_SAFE_INT:\n", "        if False:\n")]),
    ("member-names-open", "test_the_fingerprint_refuses_what_the_identity_digests_refuse[PD5]",
     [('if not all(" " <= ch <= "~" for ch in name):', "if False:")]),
    ("lone-surrogate-admitted", "test_the_fingerprint_refuses_what_the_identity_digests_refuse[PD13]",
     [("        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):\n", "        if False:\n")]),
    ("depth-off-by-one", "test_an_array_64_deep_is_admitted_and_65_deep_is_not",
     [("    if isinstance(value, list):\n        if depth >= MAX_DEPTH:",
       "    if isinstance(value, list):\n        if depth > MAX_DEPTH:")]),
    ("object-depth-open", "test_the_fingerprint_refuses_what_the_identity_digests_refuse[PD15]",
     [("    if isinstance(value, Mapping):\n        if depth >= MAX_DEPTH:",
       "    if isinstance(value, Mapping):\n        if False:")]),
    # Reading the fingerprint.
    ("any-algorithm", MEMBER.format("sha1-fingerprint"),
     [('    if fingerprint["algorithm_id"] != SHA256_ID:\n', "    if False:\n")]),
    ("any-serialization", MEMBER.format("serialization-unstated"),
     [('    if fingerprint.get("serialization_id") != JCS_ID:\n', "    if False:\n")]),
    ("other-encoding-read-as-hex", MEMBER.format("encoding-other"),
     [('    if "encoding_id" not in fingerprint:\n', '    if fingerprint.get("encoding_id") in (None, 0, 99):\n')]),
    ("value-not-decoded-at-read", REFUSE.format("malformed-fingerprint-off-the-walk"),
     [('    _string(record["value"], f"{label}.value")\n    _decoded(record, label)\n',
       '    _string(record["value"], f"{label}.value")\n')]),
    ("sha256-length-open", REFUSE.format("base64-not-a-sha256"),
     [('    if record["algorithm_id"] == SHA256_ID and len(named) != 32:\n', "    if False:\n")]),
    ("caption-unchecked", REFUSE.format("caption-disagrees-with-id"),
     [("            if code != 99 and caption != table[code]:\n", "            if False:\n")]),
    ("fingerprint-without-parent", REFUSE.format("fingerprint-without-parent-uid"),
     [('        if "parent_uid" not in value:\n            raise', '        if False:\n            raise')]),
    ("unknown-fingerprint-member", REFUSE.format("fingerprint-member-unknown"),
     [('_object(value, label, {"algorithm_id", "value"}, _FINGERPRINT_MEMBERS - {"algorithm_id", "value"})',
       'dict(value)')]),
    ("non-ocsf-delegation-read", REFUSE.format("not-an-ocsf-delegation-object"),
     [('    _string(value.get("uid"), f"{label}.uid")\n', "")]),
    # Narrowing against the bound parent.
    ("scope-subset-reversed", MEMBER.format("bound-chain"),
     [('extra = sorted(set(child["scopes"]) - set(parent["scopes"]))',
       'extra = sorted(set(parent["scopes"]) - set(child["scopes"]))')]),
    ("missing-scopes-pass", MEMBER.format("child-without-scopes"),
     [('checks.append({"id": "scopes", **base, "status": "unavailable", "reason": "scopes_not_comparable"})',
       'checks.append({"id": "scopes", **base, "status": "pass"})')]),
    ("unscoped-child-passes", MEMBER.format("child-without-audience"),
     [('checks.append({"id": "audience", **base, "status": "unavailable", "reason": "audience_not_comparable"})',
       'checks.append({"id": "audience", **base, "status": "pass"})')]),
    ("audience-not-compared", MEMBER.format("audience-outside-parent"),
     [('    elif child["audience"] != parent["audience"]:\n', "    elif False:\n")]),
    ("unscoped-parent-fails", MEMBER.format("parent-without-audience"),
     [('checks.append({"id": "audience", **base, "status": "pass", "parent": "unscoped"})',
       'checks.append({"id": "audience", **base, "status": "fail", "reason": "audience_outside_parent"})')]),
    ("expiry-not-compared", MEMBER.format("expiry-extended"),
     [('later = child["expiration_time"] > parent["expiration_time"]', "later = False")]),
    ("expiry-equal-refused", MEMBER.format("expiry-equal-to-parent"),
     [('later = child["expiration_time"] > parent["expiration_time"]',
       'later = child["expiration_time"] >= parent["expiration_time"]')]),
    ("missing-expiry-passes", MEMBER.format("child-without-expiry"),
     [('checks.append({"id": "expiry", **base, "status": "unavailable", "reason": "expiry_not_comparable"})',
       'checks.append({"id": "expiry", **base, "status": "pass"})')]),
    # The walk, the root and the verdict.
    ("repeated-uid-ignored", MEMBER.format("chain-uid-repeated"),
     [('        if parent["uid"] in seen:\n', "        if False:\n")]),
    ("root-issuer-ignored", MEMBER.format("root-of-another-issuer"),
     [('    if (current.get("issuer_uid") != root_pin["issuer_uid"]\n', "    if (False\n")]),
    ("root-uid-ignored", MEMBER.format("root-uid-not-pinned"),
     [('            or root_pin.get("uid", current["uid"]) != current["uid"]):', "            ):")]),
    ("zero-hop-root-unpinned-passes", MEMBER.format("record-whose-parent-link-was-removed"),
     [('    elif hop == 0 and "uid" not in root_pin:\n', "    elif False:\n")]),
    ("zero-hop-reads-as-chain", MEMBER.format("record-under-the-pinned-root"),
     [('SUPPORTED_REASON if checks[-1]["hops"] else ROOT_REASON', "SUPPORTED_REASON")]),
    ("open-before-contradiction", MEMBER.format("contradiction-above-an-open-hop"),
     [('(("fail", "contradicted"), ("unavailable", "not_established"))',
       '(("unavailable", "not_established"), ("fail", "contradicted"))')]),
    ("reused-record-taken", MEMBER.format("record-uid-reused"),
     [("    if len(matches) > 1:\n", "    if False:\n")]),
]


def _apply(tree: Path, edits: list[tuple[str, str]]) -> None:
    path = tree / SOURCE
    text = path.read_text(encoding="utf-8")
    for old, new in edits:
        if text.count(old) != 1:
            raise SystemExit(f"mutation snippet does not occur exactly once: {old!r}")
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


def _run(tree: Path, test: str) -> int:
    env = {**os.environ, "PYTHONPATH": str(tree / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    command = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", f"{TESTS}::{test}"]
    return subprocess.run(command, cwd=ROOT, env=env, capture_output=True, check=False).returncode


def main() -> int:
    with tempfile.TemporaryDirectory() as scratch:
        base = Path(scratch) / "base"
        shutil.copytree(ROOT / "src", base / "src")
        killers = sorted({killer for _, killer, _ in MUTATIONS})
        unmutated = [killer for killer in killers if _run(base, killer) != 0]
        if unmutated:
            print("killers that fail on the unmutated source:", *unmutated, sep="\n  ")
            return 2
        survived = []
        for name, killer, edits in MUTATIONS:
            tree = Path(scratch) / name
            shutil.copytree(base / "src", tree / "src")
            _apply(tree, edits)
            status = _run(tree, killer)
            print(f"{'killed' if status == 1 else 'SURVIVED'} {name} ({killer}) exit={status}")
            if status != 1:
                survived.append(name)
        print(f"MUTATIONS total={len(MUTATIONS)} survived={len(survived)}")
        return 1 if survived else 0


if __name__ == "__main__":
    raise SystemExit(main())
