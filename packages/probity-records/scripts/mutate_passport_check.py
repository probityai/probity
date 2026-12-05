"""Mutation check of the passport-check caller rule: apply each mutant in turn; tests/test_passport_check.py must
turn red every time.

Run from packages/probity-records: ``uv run python scripts/mutate_passport_check.py``. Exit 0 when every mutant is
killed, 1 when one survives (the tests do not hold that rule) or a target text is not in the module exactly once, 2
when the unmutated tests are not green. ``anchors`` as the only argument checks the targets and runs no test. A test
run that outlives ``TIMEOUT_S`` counts as killed (a mutant that makes the rule loop for ever is caught, not waited on);
a missing target is never a kill.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

MODULE = Path("src/probity_records/passport_check.py")
TEST = "tests/test_passport_check.py"
#: The longest one run of the test file may take before its mutant counts as killed.
TIMEOUT_S = 600
#: (text in the module, its replacement). Each target is in the module exactly once.
MUTANTS: list[tuple[str, str]] = [
    ('        if member is None:\n            return None\n', '        if False:\n            return None\n'),
    ('        if member[1] is not None:\n', '        if True:\n'),
    ('    for line in cache_control:\n        found = _directives(line)', '    for line in [",".join(cache_control)]:\n        found = _directives(line)'),
    ('    if any(name in ("no-store", "no-cache") for name, _ in directives):', '    if False:'),
    ('decimal(max_ages[0]) * 1_000_000', 'decimal(max_ages[-1]) * 1_000_000'),
    ('if not max_ages or not _DIGITS.fullmatch(max_ages[0]):', 'if not max_ages:'),
    ('    if not age:\n        return 0\n', '    if False:\n        return 0\n'),
    ('if len(age) != 1 or not _DIGITS.fullmatch(age[0]):', 'if not _DIGITS.fullmatch(age[0]):'),
    ('    if upstream is None:\n        return "passport_check_age_invalid"', '    if False:\n        return "passport_check_age_invalid"'),
    ('        if reuse:\n            return "passport_check_not_reusable"', '        if False:\n            return "passport_check_not_reusable"'),
    ('        if got.age:\n            return "passport_check_stale"', '        if False:\n            return "passport_check_stale"'),
    ('    elif current >= lifetime:', '    elif current > lifetime:'),
    ('    initial = upstream + delay\n', '    initial = delay\n'),  # Age dropped
    ('    initial = upstream + delay\n', '    initial = upstream\n'),  # the response delay dropped (RFC 9111 4.2.3)
    ('    current = initial + now - got.received_at_us', '    current = initial'),  # resident time dropped
    ('if now - answer.evaluated_at_us > lifetime + SKEW_US:', 'if now - answer.evaluated_at_us > lifetime + 2 * SKEW_US:'),
    ('    if answer.evaluated_at_us - got.received_at_us > SKEW_US:\n        return "passport_check_evaluated_in_future"', '    if False:\n        return "passport_check_evaluated_in_future"'),
    ('if answer.evaluated_at_us - got.received_at_us > SKEW_US:', 'if answer.evaluated_at_us - now > SKEW_US:'),  # anchored on the decision
    ('limit_s == 0 or max(now - answer.evaluated_at_us, current) > limit_s * 1_000_000', 'max(now - answer.evaluated_at_us, current) > limit_s * 1_000_000'),
    ('max(now - answer.evaluated_at_us, current) > limit_s', 'current > limit_s'),
    ('max(now - answer.evaluated_at_us, current) > limit_s', 'now - answer.evaluated_at_us > limit_s'),
    ('if reuse and limit_s is not None and (', 'if limit_s is not None and ('),
    ('reuse = obs.reused or now - received.received_at_us > FIRST_USE_US', 'reuse = obs.reused'),
    ('received.received_at_us > FIRST_USE_US', 'received.received_at_us >= FIRST_USE_US'),
    ('if retained is None or retained.answer.subject != answer.subject:', 'if retained is None:'),
    ('        if not within:\n            return "passport_check_superseded"', '        if False:\n            return "passport_check_superseded"'),
    ('return _judge(older, retained.got, True, now, limit) or older', 'return older'),
    ('if answer.state_version < older.state_version:', 'if answer.state_version <= older.state_version:'),
    ('if answer.state_version == older.state_version and within:', 'if answer.state_version == older.state_version:'),
    ('answer.revoked or older.revoked', 'answer.revoked'),
    ('max(answer.min_required_revision, older.min_required_revision)', 'answer.min_required_revision'),
    ('older.revoked_scopes + answer.revoked_scopes', 'answer.revoked_scopes'),
    ('if received.status != 200:', 'if received.status >= 500:'),
    ('    if answer is None:\n        return _deny("passport_check_body_invalid")', '    if False:\n        return _deny("passport_check_body_invalid")'),
    ('    if answer.subject is None:\n', '    if False:\n'),
    ('if "subject" in obs.asked and answer.subject != obs.asked["subject"]:', 'if False:'),
    ('if held is not None and obs.answered_by != held.issuer:', 'if False:'),
    ('if held is not None and answer.subject != held.subject:', 'if False:'),
    ('    if applied.revoked:\n', '    if False:\n'),
    ('    if applied.revoked_scopes:\n', '    if False:\n'),
    ('if held is not None and held.revision < applied.min_required_revision:', 'if False:'),
    ('        if held.refetched:\n', '        if False:\n'),
    ('    admitted = _admit(obs)\n    if admitted is None:\n', '    admitted = _admit(obs) or _Admitted(None)\n    if False:\n'),
    ('    if not observation_ok(obs):\n        raise _malformed("the recorded observation', '    if False:\n        raise _malformed("the recorded observation'),
    ('    if retained is None or _judge(retained, applied, False', '    if retained is not None and _judge(retained, applied, False'),  # an unreadable retained answer admitted
    ('if retained is None or _judge(retained, applied, False, applied.received_at_us, None) is not None:', 'if retained is None:'),  # the admission at receipt dropped
    ('_judge(retained, applied, False, applied.received_at_us, None)', '_judge(retained, applied, True, applied.received_at_us, None)'),  # admitted as a reuse
    ('    if retained.got.issuer != obs.answered_by:\n        return answer\n', ''),  # the retained issuer ignored
    ('    if retained.got.issuer != obs.answered_by:\n', '    if obs.held is not None and retained.got.issuer != obs.held.issuer:\n'),  # bound to the held issuer only
    ('not _text_ok(applied.issuer) or ', ''),
    ('and got.requested_at_us <= got.received_at_us', 'and True'),  # a negative response delay admitted
    ('and exact_int(got.requested_at_us) and ', 'and '),
    ('and got.received_at_us <= decided_at_us', 'and True'),
    ('and 0 <= obs.irreversible_limit_s <= MAX_LIMIT_S', 'and True'),
    ('isinstance(got.body, bytes) and len(got.body) <= MAX_BODY_BYTES', 'isinstance(got.body, bytes)'),
    ('return is_utf8_text(value) and 0 < len(value) <= MAX_TEXT', 'return is_utf8_text(value) and 0 < len(value)'),
    ('if derived != recorded:', 'if derived.outcome != recorded.outcome:'),
    ('        if recorded.outcome == PROCEED and derived.outcome != PROCEED:\n', '        if False:\n'),
    ('if stmt["subject"] != [{"digest": {"sha256": digest}, "name": name}]:', 'if False:'),
    ('if action_sha256 is not None and digest != action_sha256:', 'if False:'),
    ('if not isinstance(envelope, dict) or not set(envelope) <= _ENVELOPE_MEMBERS:', 'if not isinstance(envelope, dict):'),
    ('isinstance(entry, dict) and set(entry) <= _ENTRY_MEMBERS and isinstance(entry.get("keyid", ""), str)', 'isinstance(entry, dict)'),
    ('    if read != obs:\n', '    if False:\n'),
    ('and 100 <= received.status <= 599', 'and True'),
    ('len(value) <= MAX_FIELD_LINES', 'True'),
    ('len(line.encode("utf-8")) <= MAX_FIELD_BYTES', 'True'),
    ('    if not observation_ok(obs):\n        raise _malformed("the observation is outside', '    if False:\n        raise _malformed("the observation is outside'),
    ('    if name not in timestamps:\n', '    if False:\n'),
    ('and _count(held.revision) and isinstance(held.sha256, str)', 'and isinstance(held.sha256, str)'),
    ('found.append((ascii_lower(member[1]), member[2] or ""))', 'found.append((member[1], member[2] or ""))'),
    ('if decision["outcome"] not in OUTCOMES:', 'if False:'),
    ('if got["outcome"] != "response":', 'if False:'),
    ('set(asked) in ({"subject"}, {"authority", "identifier"})', 'True'),
    ('return received.outcome in UNANSWERED', 'return True'),
    # The four guards the r4 verification found no test for (X16, X17, X18, X20).
    (r'[ \t]*+(?:,|\Z)', r'[ \t]*+(?:,|$)'),  # X16: $ matches before a final line feed; the loop never ends
    (r'\x5d-\x7e\x80-\xff]|', r'\x5d-\x7e\x80-\U0010ffff]|'),  # X17: quoted text above Latin-1
    (('        if reuse:\n            return "passport_check_not_reusable"  # applied once, to the request it answered\n'
      '        if got.age:\n            return "passport_check_stale"'),
     ('        if got.age:\n            return "passport_check_stale"\n'
      '        if reuse:\n            return "passport_check_not_reusable"  # applied once, to the request it answered')),  # X18
    ('if held is not None and obs.answered_by != held.issuer:',
     'if held is not None and "subject" in obs.asked and obs.answered_by != held.issuer:'),  # X20
]

#: Ruling 2 (a first use counts its Age against the irreversible limit): step 7b of ``_judge``.
FIRST_USE_AGE = "if not reuse and limit_s is not None and upstream > limit_s * 1_000_000:"
MUTANTS += [
    ("    " + FIRST_USE_AGE + "\n", "    if False:\n"),  # 7b dropped
    (FIRST_USE_AGE, FIRST_USE_AGE.replace("upstream >", "upstream >=")),  # equal to the limit denies
    (FIRST_USE_AGE, FIRST_USE_AGE.replace("upstream >", "current >")),  # Age plus holding
    (FIRST_USE_AGE, FIRST_USE_AGE.replace("upstream >", "initial >")),  # the response delay counted against 7b
    (FIRST_USE_AGE, "if not reuse and upstream > (limit_s or 0) * 1_000_000:"),  # reaches a reversible action
    ('    if upstream is None:\n        return "passport_check_age_invalid"\n    # RFC 9111',  # 7b before step 1
     ("    if not reuse and limit_s is not None and (upstream is None or upstream > limit_s * 1_000_000):\n"
      '        return "passport_check_irreversible_reuse"\n'
      '    if upstream is None:\n        return "passport_check_age_invalid"\n    # RFC 9111')),
]


def green() -> bool:
    try:
        done = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", TEST],
                              capture_output=True, text=True, check=False, timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return False
    return done.returncode == 0


def main(argv: list[str]) -> int:
    original = MODULE.read_text(encoding="utf-8")
    bad = [old for old, _ in MUTANTS if original.count(old) != 1]
    for old in bad:
        print(f"BAD_ANCHOR {old!r}")
    if argv == ["anchors"]:
        print(f"ANCHORS total={len(MUTANTS)} bad={len(bad)}")
        return 1 if bad else 0
    if not green():
        print("CONTROL red: the unmutated tests fail")
        return 2
    survived = len(bad)
    try:
        for number, (old, new) in enumerate(MUTANTS, 1):
            if old in bad:
                continue
            MODULE.write_text(original.replace(old, new), encoding="utf-8")
            killed = not green()
            survived += not killed
            label = old.strip().replace("\n", " ")[:70]
            print(f"MUTANT {number:02d} {'killed' if killed else 'SURVIVED'}: {label}")
    finally:
        MODULE.write_text(original, encoding="utf-8")
    print(f"MUTANTS total={len(MUTANTS)} not_killed={survived}")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
