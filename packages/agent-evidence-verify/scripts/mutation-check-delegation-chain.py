"""Break each guard of delegation_chain_binding in a copy of the source; its named test must fail.

Each mutation replaces exact snippets (each must occur once) in a copy of src/ and runs one test, the mutation's
named killer, against that copy. The mutation counts as killed only when that one test fails on an assertion: an
``assert`` (or ``pytest.raises`` that saw no refusal) that states the decision or refusal the guard protects. A killer
that fails because the mutant crashed (a KeyError, a TypeError, a refusal where a decision was asserted) has not
shown the guard is checked, so that mutation counts as crashed, not killed. Every killer must first pass on the
unmutated copy, or the script exits 2 without a result. A mutation not killed is a guard nothing checks, and the
script exits 1 naming it. What is protected is the decision and the refusal (a CaseError against a verdict), never
message text.

That a crash is not a kill is measured, not assumed. Each crash sentinel (``SENTINELS``) makes one function raise
``KeyError("crash")`` on entry, and every distinct killer runs under every sentinel. A killer that counts as killed
under a sentinel (a catch-all that turns the crash into an assertion failure) prints ``SENTINEL_KILLED``; a killer
that crashes under no sentinel prints ``SENTINEL_UNREACHED``, because the sentinels then do not cover the code it
tests. Either exits 1. A killer that passes under a sentinel never reached that function, which is allowed.

    python scripts/mutation-check-delegation-chain.py
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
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
     [("pool.setdefault(delegation[\"uid\"], {}).setdefault(identity_key(delegation), delegation)",
       "pool.setdefault(delegation[\"uid\"], {identity_key(delegation): delegation})")]),
    ("pool-keyed-by-canonical-bytes", MEMBER.format("float-twin-hides-no-contradiction"),
     [("pool.setdefault(delegation[\"uid\"], {}).setdefault(identity_key(delegation), delegation)",
       "pool.setdefault(delegation[\"uid\"], {}).setdefault(serialize(delegation), delegation)")]),
    ("identity-key-folds-integral-floats", "test_the_identity_key_tells_types_apart[1-1.0]",
     [('        return ("float", value.hex())\n',
       '        return ("int", int(value)) if value.is_integer() else ("float", value.hex())\n')]),
    ("identity-key-folds-booleans", "test_the_identity_key_tells_types_apart[true-1]",
     [('        return ("bool", value)\n', '        return ("int", int(value))\n')]),
    ("unbound-hop-passes", "test_a_hop_whose_parent_is_not_bound_leaves_the_walk_open[parent-unbound-parent_unbound]",
     [('        return {**check, "status": "unavailable", "reason": "parent_unbound"}, None\n',
       '        return {**check, "status": "pass"}, None\n')]),
    ("absent-parent-passes", "test_a_hop_whose_parent_is_not_bound_leaves_the_walk_open[parent-absent-parent_absent]",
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
    ("integer-range-open", "test_admission_refuses_what_the_identity_digests_refuse[PD7]",
     [("        if not -MAX_SAFE_INT <= value <= MAX_SAFE_INT:\n", "        if False:\n")]),
    ("member-names-open", "test_admission_refuses_what_the_identity_digests_refuse[PD5]",
     [('if not all(" " <= ch <= "~" for ch in name):', "if False:")]),
    ("lone-surrogate-admitted", "test_admission_refuses_what_the_identity_digests_refuse[PD13]",
     [("        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):\n", "        if False:\n")]),
    ("depth-off-by-one", "test_an_array_64_deep_is_admitted_and_65_deep_is_not",
     [("    if isinstance(value, list):\n        if depth >= MAX_DEPTH:",
       "    if isinstance(value, list):\n        if depth > MAX_DEPTH:")]),
    ("object-depth-open", "test_admission_refuses_what_the_identity_digests_refuse[PD15]",
     [("    if isinstance(value, Mapping):\n        if depth >= MAX_DEPTH:",
       "    if isinstance(value, Mapping):\n        if False:")]),
    # Reading the fingerprint.
    ("any-algorithm", MEMBER.format("sha1-fingerprint"),
     [('    if fingerprint["algorithm_id"] != SHA256_ID:\n', "    if False:\n")]),
    ("any-serialization", MEMBER.format("serialization-unstated"),
     [('    if fingerprint.get("serialization_id") != JCS_ID:\n', "    if False:\n")]),
    ("base64url-read-unpadded", REFUSE.format("base64url-without-padding"),
     [("return strictb64.std(value) if encoding == 2 else _base64url(value)",
       "return strictb64.std(value) if encoding == 2 else strictb64.url(value)")]),
    ("base64url-padding-optional", REFUSE.format("base64url-without-padding"),
     [("return strictb64.std(value) if encoding == 2 else _base64url(value)",
       'return strictb64.std(value) if encoding == 2 else _base64url(value + "=" * (-len(value) % 4))')]),
    ("base64url-spelling-open",
     "test_a_base64url_value_with_any_byte_outside_its_spelling_is_refused[unused-bits-set]",
     [('    if base64.urlsafe_b64encode(out).decode("ascii") != text:\n', "    if False:\n")]),
    ("other-encoding-read-as-hex", MEMBER.format("encoding-other"),
     [('    if "encoding_id" not in fingerprint:\n', '    if fingerprint.get("encoding_id") in (None, 0, 99):\n')]),
    ("value-not-decoded-at-read",
     "test_a_malformed_fingerprint_nothing_else_reads_is_refused_when_the_export_is_read",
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
    ("non-ocsf-delegation-read", "test_a_delegation_that_is_not_the_ocsf_object_is_refused[delegation1]",
     [('    _string(value.get("uid"), f"{label}.uid")\n', "")]),
    ("datetime-sibling-any-string", REFUSE.format("datetime-sibling-not-a-datetime"),
     [("if name in value and not (isinstance(value[name], str) and _DATETIME.fullmatch(value[name])):",
       "if name in value and not isinstance(value[name], str):")]),
    ("datetime-sibling-prefix-match", REFUSE.format("datetime-sibling-not-a-datetime"),
     [("_DATETIME.fullmatch(value[name])", "_DATETIME.match(value[name])")]),
    ("empty-scope-label-admitted", REFUSE.format("empty-scope-label-in-the-root"),
     [('all(isinstance(s, str) and s for s in value["scopes"])', 'all(isinstance(s, str) for s in value["scopes"])')]),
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
     [('("issuer_uid", current.get("issuer_uid") == root_pin["issuer_uid"])', '("issuer_uid", True)')]),
    ("root-uid-ignored", MEMBER.format("root-uid-not-pinned"),
     [('("uid", root_pin.get("uid", current["uid"]) == current["uid"])', '("uid", True)')]),
    ("zero-hop-root-unpinned-passes", MEMBER.format("record-whose-parent-link-was-removed"),
     [('    if hop == 0 and "uid" not in root_pin and "sha256" not in root_pin:\n', "    if False:\n")]),
    ("zero-hop-reads-as-chain", MEMBER.format("record-under-the-pinned-root"),
     [('SUPPORTED_REASON if root["hops"] else ROOT_REASON', "SUPPORTED_REASON")]),
    ("verdict-reads-the-last-check", "test_the_verdict_reads_the_root_check_by_its_id",
     [('    root = next(check for check in checks if check["id"] == "root")\n', "    root = checks[-1]\n")]),
    ("open-before-contradiction", MEMBER.format("contradiction-above-an-open-hop"),
     [('(("fail", "contradicted"), ("unavailable", "not_established"))',
       '(("unavailable", "not_established"), ("fail", "contradicted"))')]),
    ("reused-record-taken", MEMBER.format("record-uid-reused"),
     [("    if len(matches) > 1:\n", "    if False:\n")]),
    ("record-keyed-by-canonical-bytes", MEMBER.format("record-uid-reused-by-number-type"),
     [("matches.setdefault(identity_key(event), event)", "matches.setdefault(serialize(event), event)")]),
    # The root rule: the export binds the root's uid to the root's content and nothing else.
    ("root-objects-ignored", MEMBER.format("record-delegation-differs-from-the-pinned-root"),
     [('    objects = sum(identity_key(fingerprint_input(other)) != own for other in pool.get(root["uid"], []))\n',
       "    objects = 0\n")]),
    ("root-objects-read-number-type-alike",
     MEMBER.format("record-delegation-differs-from-the-pinned-root-by-number-type"),
     [("    own = identity_key(fingerprint_input(root))\n", "    own = serialize(fingerprint_input(root))\n"),
      ("    objects = sum(identity_key(fingerprint_input(other)) != own",
       "    objects = sum(serialize(fingerprint_input(other)) != own")]),
    ("root-objects-count-datetime-siblings", MEMBER.format("record-delegation-beside-its-own-copy"),
     [("    own = identity_key(fingerprint_input(root))\n", "    own = identity_key(root)\n"),
      ("    objects = sum(identity_key(fingerprint_input(other)) != own", "    objects = sum(identity_key(other) != own")]),
    ("root-objects-read-in-one-order", MEMBER.format("bound-chain-then-a-widened-root-copy"),
     [('    objects = sum(identity_key(fingerprint_input(other)) != own for other in pool.get(root["uid"], []))\n',
       ("    objects = sum(identity_key(fingerprint_input(other)) != own\n"
        '                  for other in pool.get(root["uid"], [])[:-1])\n'))]),
    ("root-fingerprints-ignored", MEMBER.format("root-bound-elsewhere-by-a-sibling-fingerprint"),
     [('                differing.append({"child_uid": child["uid"], "named_sha256": named.hex()})\n',
       "                pass\n")]),
    ("root-fingerprint-compared-as-text", MEMBER.format("root-named-by-its-own-child-in-base64url"),
     [("            elif named.hex() != digest:\n",
       '            elif child["parent_fingerprint"]["value"] != digest:\n')]),
    ("root-fingerprint-unreadable-passes", MEMBER.format("root-named-by-an-unreadable-sibling-fingerprint"),
     [("    if unreadable:\n", "    if False:\n")]),
    ("root-uid-only-child-counts", MEMBER.format("root-named-by-uid-only"),
     [('            if "parent_fingerprint" not in child:\n                continue\n',
       ('            if "parent_fingerprint" not in child:\n'
        '                differing.append({"child_uid": child["uid"], "named_sha256": None})\n'
        "                continue\n"))]),
    ("root-out-of-domain-matches-anything", MEMBER.format("record-delegation-outside-the-domain-named-by-a-sibling"),
     [("            elif named.hex() != digest:\n",
       "            elif digest is not None and named.hex() != digest:\n")]),
    ("root-rule-at-zero-hops-only", MEMBER.format("fabricated-root-beside-the-genuine-root"),
     [("    if objects or differing:\n", "    if hop == 0 and (objects or differing):\n")]),
    ("root-rule-needs-uid-pin", MEMBER.format("fabricated-root-against-the-issuer-pin"),
     [("    if objects or differing:\n", '    if "uid" in root_pin and (objects or differing):\n')]),
    ("root-unreadable-before-differing", MEMBER.format("root-bound-elsewhere-and-unreadable"),
     [(('    if objects or differing:\n        return {**root, **evidence, "status": "unavailable", '
        '"reason": "root_uid_reused"}\n    if unreadable:\n'),
       ('    if unreadable:\n        return {**root, **evidence, "status": "unavailable", '
        '"reason": "root_fingerprint_unreadable"}\n    if objects or differing:\n')),
      (('not reading it.\n        return {**root, **evidence, "status": "unavailable", '
        '"reason": "root_fingerprint_unreadable"}\n'),
       'not reading it.\n        return {**root, **evidence, "status": "unavailable", "reason": "root_uid_reused"}\n')]),
    # The content pin.
    ("content-pin-ignored", MEMBER.format("fabricated-root-against-a-content-pin"),
     [('("sha256", "sha256" not in root_pin\n', '("sha256", True\n')]),
    ("root-rule-skipped-under-content-pin", MEMBER.format("widened-root-copy-against-a-content-pin"),
     [("    objects, differing, unreadable = _root_bindings(current, pool)\n",
       ("    objects, differing, unreadable = (_root_bindings(current, pool) if 'sha256' not in root_pin\n"
        "                                      else (0, [], []))\n"))]),
    ("content-pin-not-a-root-identity", MEMBER.format("record-under-a-root-pinned-by-content"),
     [('    if hop == 0 and "uid" not in root_pin and "sha256" not in root_pin:\n',
       '    if hop == 0 and "uid" not in root_pin:\n')]),
    ("content-pin-any-spelling", REFUSE.format("root-content-pin-not-lowercase-hex"),
     [('        _digest(pin["sha256"], "assessment.root.sha256")\n', "        pass\n")]),
]


#: Crash sentinels: each makes one function raise ``KeyError("crash")`` on entry. Every distinct killer is run under
#: every sentinel, and none may count as killed. _root_pin (a policy refusal), _fingerprint (read directly by the
#: Base64URL spelling killer) and _verdict (read directly by the verdict-order killer) are reached by killers no other
#: sentinel reaches.
SENTINELS = ("_admit", "identity_key", "_delegation", "walk", "_root_bindings", "_root_pin", "_fingerprint",
             "_verdict")


def _apply(tree: Path, edits: list[tuple[str, str]]) -> None:
    path = tree / SOURCE
    text = path.read_text(encoding="utf-8")
    for old, new in edits:
        if text.count(old) != 1:
            raise SystemExit(f"mutation snippet does not occur exactly once: {old!r}")
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


def killed_by_assertion(message: str) -> bool:
    """Did a killer fail on its own assertion (the decision or refusal it states), rather than on a crash?"""
    return message.startswith(("assert ", "AssertionError", "Failed: DID NOT RAISE"))


def _run(tree: Path, test: str) -> tuple[int, str]:
    """The killer's pytest exit status and the message of its failure ('' when it passed)."""
    env = {**os.environ, "PYTHONPATH": str(tree / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    report = tree / "junit.xml"
    command = [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", f"--junitxml={report}",
               f"{TESTS}::{test}"]
    status = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, check=False).returncode
    failures = ET.parse(report).getroot().iter("failure") if report.is_file() else iter(())
    return status, next((failure.get("message", "") for failure in failures), "")


def _sentinel_edits(text: str, function: str) -> list[tuple[str, str]]:
    """The edit that makes ``function`` raise ``KeyError("crash")`` on entry: a crash, never a decision."""
    found = re.findall(rf"^def {re.escape(function)}\(.*\n", text, flags=re.MULTILINE)
    if len(found) != 1:
        raise SystemExit(f"sentinel function is not defined exactly once on one line: {function}")
    return [(found[0], found[0] + '    raise KeyError("crash")\n')]


def _run_many(tree: Path, tests: list[str]) -> dict[str, tuple[str, str]]:
    """Each test's outcome in one pytest run against ``tree``: ('passed' | 'killed' | 'crashed', failure message)."""
    env = {**os.environ, "PYTHONPATH": str(tree / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    report = tree / "junit.xml"
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={report}",
               *(f"{TESTS}::{test}" for test in tests)]
    subprocess.run(command, cwd=ROOT, env=env, capture_output=True, check=False)
    outcomes: dict[str, tuple[str, str]] = {}
    for case in ET.parse(report).getroot().iter("testcase") if report.is_file() else ():
        failure, error = case.find("failure"), case.find("error")
        if failure is not None:
            message = failure.get("message", "")
            outcomes[case.get("name", "")] = ("killed" if killed_by_assertion(message) else "crashed", message)
        elif error is not None:
            outcomes[case.get("name", "")] = ("crashed", error.get("message", ""))
        elif case.find("skipped") is None:
            outcomes[case.get("name", "")] = ("passed", "")
    missing = [test for test in tests if test not in outcomes]
    if missing:
        raise SystemExit(f"no outcome recorded for {len(missing)} killer(s): {missing[:3]}")
    return outcomes


def sentinel_check(scratch: Path) -> tuple[list[tuple[str, str]], list[str]]:
    """Run every distinct killer against every crash sentinel; return the (sentinel, killer) pairs counted as killed
    and the killers that no sentinel crashed. Both must be empty: a crash never counts as a kill (invariant 1), and
    every killer reaches at least one sentinel, so the sentinels cover the code each killer tests (invariant 2)."""
    killers = sorted({killer for _, killer, _ in MUTATIONS})
    text = (ROOT / SOURCE).read_text(encoding="utf-8")
    crashed_under: dict[str, list[str]] = {killer: [] for killer in killers}
    killed: list[tuple[str, str]] = []
    for function in SENTINELS:
        tree = scratch / f"sentinel-{function}"
        shutil.copytree(ROOT / "src", tree / "src")
        _apply(tree, _sentinel_edits(text, function))
        outcomes = _run_many(tree, killers)
        for killer in killers:
            outcome, message = outcomes[killer]
            if outcome == "killed":
                killed.append((function, killer))
                print(f"SENTINEL_KILLED {function} {killer} failure={message.splitlines()[0] if message else ''!r}")
            elif outcome == "crashed":
                crashed_under[killer].append(function)
        counts = {kind: sum(outcomes[k][0] == kind for k in killers) for kind in ("crashed", "passed", "killed")}
        print(f"SENTINEL {function} crashed={counts['crashed']} passed={counts['passed']} killed={counts['killed']}")
    unreached = [killer for killer in killers if not crashed_under[killer]]
    for killer in unreached:
        print(f"SENTINEL_UNREACHED {killer}")
    print(f"SENTINELS total={len(SENTINELS)} killers={len(killers)} killed={len(killed)} unreached={len(unreached)}")
    return killed, unreached


def main() -> int:
    with tempfile.TemporaryDirectory() as scratch:
        base = Path(scratch) / "base"
        shutil.copytree(ROOT / "src", base / "src")
        killers = sorted({killer for _, killer, _ in MUTATIONS})
        unmutated = [killer for killer in killers if _run(base, killer)[0] != 0]
        if unmutated:
            print("killers that fail on the unmutated source:", *unmutated, sep="\n  ")
            return 2
        survived = []
        for name, killer, edits in MUTATIONS:
            tree = Path(scratch) / name
            shutil.copytree(base / "src", tree / "src")
            _apply(tree, edits)
            status, message = _run(tree, killer)
            killed = status == 1 and killed_by_assertion(message)
            outcome = "killed" if killed else "CRASHED" if status == 1 else "SURVIVED"
            print(f"{outcome} {name} ({killer}) exit={status} failure={message.splitlines()[0] if message else ''!r}")
            if not killed:
                survived.append(name)
        print(f"MUTATIONS total={len(MUTATIONS)} survived={len(survived)}")
        sentinel_killed, unreached = sentinel_check(Path(scratch) / "sentinels")
        return 1 if survived or sentinel_killed or unreached else 0


if __name__ == "__main__":
    raise SystemExit(main())
