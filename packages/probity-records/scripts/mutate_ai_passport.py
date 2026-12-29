#!/usr/bin/env python3
"""Mutation check of the AI Passport roles: apply each mutant in turn; the role tests must turn red every time.

The verifier and issuer (``ai_passport.py``) and the Revocation Check v1 responder (``ai_passport_responder.py``) are
guards from the first line to the last: each refusal in them is a branch, a bound or a comparison that a test must hold.
Every mutant below removes or weakens exactly one guard (a refusal turned off, a bound moved by one, a comparison
loosened, a type check dropped). ``tests/test_ai_passport.py``, ``tests/test_ai_passport_responder.py`` and
``tests/test_ai_passport_signer_stake.py`` (``TESTS``) must fail on each one.

Run from packages/probity-records: ``uv run python scripts/mutate_ai_passport.py [--jobs N] [--report]``. Each mutant
ends as one of: ``killed`` (the tests ran and some failed), ``killed_memory`` (a kill that ran out of its memory cap),
``timeout`` (the clock; a kill), ``SURVIVED`` (the tests hold nothing against it) or ``ERROR rc=N`` (anything else: a
collection error, a crash, a SIGKILL; that is NOT a kill, and it counts as not killed) or ``invalid`` (the mutated module
does not compile, so no test is run on it; also NOT a kill and counted as not killed). Exit 0 when every mutant is
killed, 1 when one is not or a target text is not in its module exactly once, 2 when the arguments are wrong or the
unmutated tests are not green. ``--report`` exits 0 whenever every mutant has a verdict: the ``MUTANTS total=T
not_killed=N ...`` line carries the result, for a job whose own status a lander reads. ``anchors`` as the only argument
checks the targets and runs no test. Each worker mutates its own copy of the package, so the checkout is never written
(every test process runs with PYTHONDONTWRITEBYTECODE). Before any mutant, the unmutated tests run in EACH worker copy
with that worker's own environment; a copy in which they fail stops the run with ``CONTROL red`` and exit 2, so a test
that holds only in the checkout never turns every mutant into a kill.
Every pytest process is held to ``MEMORY_CAP_BYTES`` of data, so a mutant that allocates without bound (the parent walk
with its cycle guard removed) ends alone, in seconds, instead of taking the memory of the whole job; pytest then gets
``MEMORY_RESERVE_BYTES`` more to report it, so the kill reads the same on every host. A job needs jobs x (cap + reserve).

Some guards are redundant by design (a second size check beside the parser's own, a leading ``isinstance`` before a
check that implies it), so no test can tell a mutant of them from the original. ``REGISTRY`` lists those mutants, and a
listing is never taken on trust. Each entry is keyed by the mutant's identity (the module, the scope and the digests of
the statement that holds the mutation, before and after, over the syntax tree, so a reformat keeps it), carries the
digests of the statement that holds it and of every piece of code its reason leans on, the exact set of callers where the
reason needs one, and the name of a function in ``WITNESSES`` that asserts the reason's facts. Before any mutant runs,
every digest and call-site set is recomputed and every witness is run on the unmutated copy of each worker; a failure of
any of these stops the run with exit 2 and no ``MUTANTS`` line. After the run an entry counts as equivalent only when its
mutant read exactly ``SURVIVED``; any other verdict makes it ``EQUIVALENT_STALE`` and is counted in ``not_killed``.
``anchors`` runs the same static checks and the witnesses. ``equivalents --print N`` prints the entry of mutant N with the
digests generated, so no digest is typed by hand.
"""

from __future__ import annotations

import argparse
import ast
import copy
import functools
import hashlib
import importlib.metadata
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

V = Path("src/probity_records/ai_passport.py")
R = Path("src/probity_records/ai_passport_responder.py")
TESTS = ("tests/test_ai_passport.py", "tests/test_ai_passport_responder.py", "tests/test_ai_passport_signer_stake.py")
#: The mutants no test can tell from the original, one entry each, and the functions that re-prove each entry's premise.
REGISTRY = Path("scripts/mutate_ai_passport.equivalent.toml")
WITNESSES = Path("scripts/mutate_ai_passport_witnesses.py")
#: Every module a registry entry's call-site set is read from.
SOURCES = Path("src/probity_records")
CLASSES = ("algebraic", "dataflow", "caller-precondition")
#: A mutant that makes a test loop forever is killed by the clock, and the line says so.
TIMEOUT_S = 600
#: The data one pytest process may hold (RLIMIT_DATA: the heap and private mappings). A mutant that allocates without
#: bound raises MemoryError in its own process; the unmutated control runs under the same cap, so a cap too tight for
#: the real tests turns the control red and never turns every mutant into a kill.
MEMORY_CAP_BYTES = 2 << 30
#: The room above the cap that pytest gets once a test phase has ended in a MemoryError. The test still holds what it
#: took (pytest keeps the failing frame for post-mortem; a global keeps it for ever), so without it the report, the
#: summary and every plugin's session-end work run on whatever the allocator left below the cap, and how much that is
#: depends on the host: on an HPG node the hypothesis plugin's summary hook imports hypothesis there, from source, runs out
#: and ends the process with status 1. The test itself never gets this room: the hard limit is cap + reserve, the soft
#: limit stays the cap until a phase has ended in a MemoryError.
MEMORY_RESERVE_BYTES = 256 << 20
#: The child process: limit its data, run pytest in it and end with 100 plus pytest's own exit code, except that a
#: collection error always ends 102 and a run whose failure is a MemoryError raised in a test phase (the cap's own signal,
#: read from the exception and never from output text) ends 110. ``-x`` folds a collection error into exit code 1, the
#: code of a failed test, so the code alone cannot tell the two apart; the plugin asks pytest. Only this launcher ends 100
#: to 105 and 110, so a crash (1), a SIGKILL (-9) or any other status is never read as the tests' verdict.
_LAUNCHER = """\
import resource, sys
cap = int(sys.argv.pop(1))
reserve = int(sys.argv.pop(1))
resource.setrlimit(resource.RLIMIT_DATA, (cap, cap + reserve))
import pytest


def lift():
    resource.setrlimit(resource.RLIMIT_DATA, (cap + reserve, cap + reserve))


class Judge:
    collection_error = False
    memory = False

    def pytest_collectreport(self, report):
        if report.failed:
            self.collection_error = True

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_setup(self, item):
        try:
            return (yield)
        except MemoryError:
            lift()
            raise

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_call(self, item):
        try:
            return (yield)
        except MemoryError:
            lift()
            raise

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_teardown(self, item, nextitem):
        try:
            return (yield)
        except MemoryError:
            lift()
            raise

    @pytest.hookimpl(wrapper=True)
    def pytest_runtest_makereport(self, item, call):
        report = yield
        if call.excinfo is not None and isinstance(call.excinfo.value, MemoryError):
            if report.failed:
                self.memory = True
            else:  # an expected MemoryError (xfail): the run goes on, and the next test gets the cap, not the reserve
                resource.setrlimit(resource.RLIMIT_DATA, (cap, cap + reserve))
        return report


judge = Judge()
code = int(pytest.main(sys.argv[1:], plugins=[judge]))
if judge.collection_error:
    code = 2
elif code == 1 and judge.memory:
    code = 10
sys.exit(100 + code)
"""
#: pytest's exit code 0 (all passed) and 1 (some failed), shifted by 100, and the launcher's 110 (failed on a MemoryError);
#: every other status is an ERROR.
_STATUS = {100: "SURVIVED", 101: "killed", 110: "killed_memory"}
_VERDICT = re.compile(r"killed|killed_memory|SURVIVED|timeout|invalid|ERROR rc=-?\d+")

#: (module, text in it, its replacement). Each target is in its module exactly once.
MUTANTS: list[tuple[Path, str, str]] = [
    # -- signature: the protected header (section 4) ----------------------------------------------------------------
    (V, '"crit" in header or "b64" in header or not _KEY_REFERENCES.isdisjoint(header)',
        '"b64" in header or not _KEY_REFERENCES.isdisjoint(header)'),  # crit allowed
    (V, '"crit" in header or "b64" in header or not _KEY_REFERENCES.isdisjoint(header)',
        '"crit" in header or not _KEY_REFERENCES.isdisjoint(header)'),  # b64 allowed
    (V, '"crit" in header or "b64" in header or not _KEY_REFERENCES.isdisjoint(header)',
        '"crit" in header or "b64" in header'),  # a key reference allowed
    (V, '"jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256"', '"jwk", "x5u", "x5c", "x5t", "x5t#S256"'),  # jku
    (V, '"jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256"', '"jku", "x5u", "x5c", "x5t", "x5t#S256"'),  # jwk
    (V, '"jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256"', '"jku", "jwk", "x5c", "x5t", "x5t#S256"'),  # x5u
    (V, '"jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256"', '"jku", "jwk", "x5u", "x5t", "x5t#S256"'),  # x5c
    (V, '"jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256"', '"jku", "jwk", "x5u", "x5c", "x5t#S256"'),  # x5t
    (V, '"jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256"', '"jku", "jwk", "x5u", "x5c", "x5t"'),  # x5t#S256
    (V, 'if typ is not None and not (isinstance(typ, str) and ascii_lower(typ) in TYPS):', 'if False:'),
    (V, 'ascii_lower(typ) in TYPS', 'typ in TYPS'),  # typ compared case-sensitively
    (V, 'if typ is not None and not (isinstance(typ, str) and', 'if not (isinstance(typ, str) and'),  # typ required
    (V, 'if typ is not None and not (isinstance(typ, str) and ascii_lower(typ) in TYPS):',
        'if typ is not None and not ascii_lower(str(typ)) in TYPS:'),  # a non-string typ read as its text
    (V, '"application/ai-passport+jws", "jose", "application/jose"', '"application/ai-passport+jws", "jose"'),
    (V, '"ai-passport+jws", "application/ai-passport+jws"', '"application/ai-passport+jws"'),
    (V, 'if not isinstance(header, dict):\n        return "the protected header is not a JSON object"',
        'if False:\n        return "the protected header is not a JSON object"'),
    (V, 'if header.get("alg") != key.alg:', 'if False:'),
    (V, 'if len(signature) != 64:', 'if False:'),
    (V, 'if len(signature) != 64:', 'if len(signature) < 64:'),
    (V, 'key = anchor.keys.get(kid) if isinstance(kid, str) else None', 'key = anchor.keys.get(kid)'),
    (V, 'anchor = anchors.issuers.get(issuer) if isinstance(issuer, str) else None', 'anchor = anchors.issuers.get(issuer)'),
    (V, 'if not isinstance(signatures, list) or len(signatures) != 1:', 'if not isinstance(signatures, list) or not signatures:'),
    (V, 'if not isinstance(signatures, list) or len(signatures) != 1:', 'if not isinstance(signatures, list):'),
    (V, 'if not isinstance(entry, dict) or set(entry) != _SIGNATURE_MEMBERS:',
        'if not isinstance(entry, dict) or not _SIGNATURE_MEMBERS <= set(entry):'),  # extra members allowed
    (V, 'if not isinstance(entry, dict) or set(entry) != _SIGNATURE_MEMBERS:',
        'if not isinstance(entry, dict) or not set(entry) <= _SIGNATURE_MEMBERS:'),  # a member left out allowed
    (V, 'if not isinstance(passport, dict):\n        return "the Passport is not a JSON object"',
        'if False:\n        return "the Passport is not a JSON object"'),
    (V, 'body = {name: value for name, value in passport.items() if name != "signatures"}', 'body = dict(passport)'),
    (V, 'signing_input = entry["protected"].encode("ascii") + b"." + _b64url(canon).encode("ascii")\n    der',
        'signing_input = _b64url(canon).encode("ascii")\n    der'),  # the header is not signed
    (V, 'int.from_bytes(signature[:32]), int.from_bytes(signature[32:])', 'int.from_bytes(signature[32:]), int.from_bytes(signature[:32])'),
    # -- the I-JSON reader (section 4, RFC 7493) --------------------------------------------------------------------
    (V, 'if not isinstance(raw, bytes | bytearray) or len(raw) > limit:', 'if not isinstance(raw, bytes | bytearray) or len(raw) > limit + 1:'),
    (V, 'if not isinstance(raw, bytes | bytearray) or len(raw) > limit:', 'if not isinstance(raw, bytes | bytearray):'),
    (V, 'MAX_PASSPORT_BYTES: Final = 1 << 20', 'MAX_PASSPORT_BYTES: Final = 1 << 21'),
    (V, 'MAX_HEADER_BYTES: Final = 4096', 'MAX_HEADER_BYTES: Final = 8192'),
    (V, 'if not _ijson(value):\n        raise ValueError("not I-JSON")', 'if False:\n        raise ValueError("not I-JSON")'),
    (V, 'FLOAT_BOUND: Final = float(2**53)', 'FLOAT_BOUND: Final = float(2**54)'),
    (V, 'return abs(value) < FLOAT_BOUND', 'return abs(value) <= FLOAT_BOUND'),
    (V, 'return abs(value) < FLOAT_BOUND', 'return value < FLOAT_BOUND'),  # a large negative float allowed
    (V, 'return abs(value) < FLOAT_BOUND', 'return True'),
    (V, 'MAX_INT: Final = 2**53 - 1', 'MAX_INT: Final = 2**53'),
    (V, 'return -MAX_INT <= value <= MAX_INT', 'return value <= MAX_INT'),  # a large negative integer allowed
    (V, 'return -MAX_INT <= value <= MAX_INT', 'return -MAX_INT <= value'),  # a large positive integer allowed
    (V, 'if depth > 64:\n        return False', 'if depth > 640:\n        return False'),
    (V, 'if isinstance(value, str):\n        return not _noncharacter(value)', 'if isinstance(value, str):\n        return True'),
    (V, 'return all(not _noncharacter(k) and _ijson(v, depth + 1) for k, v in value.items())',
        'return all(_ijson(v, depth + 1) for k, v in value.items())'),  # a noncharacter in a member name allowed
    (V, 'return all(not _noncharacter(k) and _ijson(v, depth + 1) for k, v in value.items())',
        'return all(not _noncharacter(k) for k in value)'),  # member values left unread
    (V, 'if isinstance(value, list):\n        return all(_ijson(item, depth + 1) for item in value)',
        'if isinstance(value, list):\n        return True'),
    (V, 'return any(0xFDD0 <= ord(c) <= 0xFDEF or (ord(c) & 0xFFFE) == 0xFFFE for c in text)',
        'return any((ord(c) & 0xFFFE) == 0xFFFE for c in text)'),  # the Arabic presentation block allowed
    (V, 'return any(0xFDD0 <= ord(c) <= 0xFDEF or (ord(c) & 0xFFFE) == 0xFFFE for c in text)',
        'return any(0xFDD0 <= ord(c) <= 0xFDEF for c in text)'),  # the plane-end noncharacters allowed
    (V, '0xFDD0 <= ord(c) <= 0xFDEF', '0xFDD1 <= ord(c) <= 0xFDEF'),
    (V, '0xFDD0 <= ord(c) <= 0xFDEF', '0xFDD0 <= ord(c) <= 0xFDEE'),
    (V, '(ord(c) & 0xFFFE) == 0xFFFE', '(ord(c) & 0xFFFF) == 0xFFFE'),  # only the first of each pair
    (V, '(ord(c) & 0xFFFE) == 0xFFFE', '(ord(c) & 0xFFFF) == 0xFFFF'),  # only the second of each pair
    # -- the members (sections 3, 3.3, 8.5) -------------------------------------------------------------------------
    (V, 'if passport.get("schema_version") != SCHEMA_VERSION:', 'if False:'),
    (V, 'if not _bounded(passport.get("subject")):', 'if not _text(passport.get("subject")):'),
    (V, 'if not _bounded(passport.get("subject")):', 'if False:'),
    (V, 'if not _one_of(passport.get("subject_type"), SUBJECT_TYPES):', 'if False:'),
    (V, 'if not _one_of(passport.get("subject_type"), SUBJECT_TYPES):', 'if not isinstance(passport.get("subject_type"), str):'),
    (V, 'SUBJECT_TYPES: Final = frozenset({"agent", "harness", "tool_server", "model_endpoint"})',
        'SUBJECT_TYPES: Final = frozenset({"agent", "harness", "tool_server"})'),
    (V, 'if _origin(passport.get("issuer")) is None or not _bounded(passport.get("issuer")):',
        'if not _bounded(passport.get("issuer")):'),
    (V, 'if _origin(passport.get("issuer")) is None or not _bounded(passport.get("issuer")):',
        'if _origin(passport.get("issuer")) is None:'),
    (V, 'if not (isinstance(revision, int) and exact_int(revision) and revision >= 1):',
        'if not (isinstance(revision, int) and revision >= 1):'),
    (V, 'if not (isinstance(revision, int) and exact_int(revision) and revision >= 1):',
        'if not (isinstance(revision, int) and exact_int(revision) and revision >= 0):'),
    (V, 'if not (isinstance(revision, int) and exact_int(revision) and revision >= 1):',
        'if not (exact_int(revision) and revision >= 1):'),  # a boolean is a revision
    (V, 'except (ValueError, OverflowError):\n        return "valid_from or valid_to is not an RFC 3339 instant"',
        'except ValueError:\n        return "valid_from or valid_to is not an RFC 3339 instant"'),
    (V, 'if end <= start:', 'if end < start:'),
    (V, 'if end <= start:', 'if False:'),
    (V, 'if not isinstance(passport.get("status"), dict):', 'if False:'),
    (V, 'if not isinstance(bindings, list) or not all(_binding_ok(entry) for entry in bindings):',
        'if not isinstance(bindings, list):'),
    (V, 'if not isinstance(bindings, list) or not all(_binding_ok(entry) for entry in bindings):',
        'if not isinstance(bindings, list) or not any(_binding_ok(entry) for entry in bindings) and bindings:'),
    (V, 'if not isinstance(context, dict):\n        return "business_context is not an object"',
        'if False:\n        return "business_context is not an object"'),
    (V, 'if not _has_manager(context):', 'if False:'),
    (V, 'if issuance is not None and not _one_of(issuance, ISSUANCE_CLASSES):', 'if False:'),
    (V, 'if issuance is not None and not _one_of(issuance, ISSUANCE_CLASSES):', 'if not isinstance(issuance, str | type(None)):'),
    (V, 'ISSUANCE_CLASSES: Final = frozenset({"owned", "proxy"})', 'ISSUANCE_CLASSES: Final = frozenset({"owned"})'),
    (V, 'for member in ("name", "description", "issued_at"):', 'for member in ("name", "description"):'),
    (V, 'for member in ("name", "description", "issued_at"):', 'for member in ("description", "issued_at"):'),
    (V, 'for member in ("name", "description", "issued_at"):', 'for member in ("name", "issued_at"):'),
    (V, 'if member in passport and not isinstance(passport[member], str):', 'if False:'),
    (V, 'if not isinstance(entry, dict) or not _text(entry.get("identifier")):', 'if not isinstance(entry, dict):'),
    (V, 'if not isinstance(authority, dict):\n        return False', 'if False:\n        return False'),
    (V, 'if not (has_id or has_name):', 'if False:'),
    (V, 'if has_id and not (_text(authority["id"]) and _ABSOLUTE_URI.fullmatch(authority["id"])):',
        'if has_id and not _text(authority["id"]):'),
    (V, 'if has_id and not (_text(authority["id"]) and _ABSOLUTE_URI.fullmatch(authority["id"])):',
        'if has_id and not isinstance(authority["id"], str):'),
    (V, 'return not has_name or _text(authority["name"])', 'return True'),
    (V, 'return not has_name or _text(authority["name"])', 'return not has_name or isinstance(authority["name"], str)'),
    (V, 'return isinstance(accountable, list) and any(', 'return any('),
    (V, 'isinstance(entry, dict) and entry.get("role") == "manager"\n        and (_text(entry.get("principal")) or _text(entry.get("name")))',
        'isinstance(entry, dict) and (_text(entry.get("principal")) or _text(entry.get("name")))'),  # any role
    (V, 'and (_text(entry.get("principal")) or _text(entry.get("name")))', 'and True'),
    (V, 'and (_text(entry.get("principal")) or _text(entry.get("name")))', 'and _text(entry.get("principal"))'),
    (V, 'and (_text(entry.get("principal")) or _text(entry.get("name")))', 'and _text(entry.get("name"))'),
    (V, 'return _text(value) and len(value) <= passport_check.MAX_TEXT', 'return _text(value)'),
    (V, 'return _text(value) and len(value) <= passport_check.MAX_TEXT', 'return _text(value) and len(value) < passport_check.MAX_TEXT'),
    (V, 'return isinstance(value, str) and value in allowed', 'return value in allowed'),
    # -- validity, parent (sections 3.4, 6, 14) ---------------------------------------------------------------------
    (V, 'if not micros(passport["valid_from"]) <= now_us < micros(passport["valid_to"]):',
        'if not micros(passport["valid_from"]) < now_us < micros(passport["valid_to"]):'),
    (V, 'if not micros(passport["valid_from"]) <= now_us < micros(passport["valid_to"]):',
        'if not micros(passport["valid_from"]) <= now_us <= micros(passport["valid_to"]):'),
    (V, 'if not micros(passport["valid_from"]) <= now_us < micros(passport["valid_to"]):',
        'if not now_us < micros(passport["valid_to"]):'),
    (V, 'if not micros(passport["valid_from"]) <= now_us < micros(passport["valid_to"]):',
        'if not micros(passport["valid_from"]) <= now_us:'),
    (V, 'if not isinstance(anchors, Anchors) or not exact_int(now_us):', 'if not isinstance(anchors, Anchors):'),
    (V, 'refetched = refetched is True', 'refetched = bool(refetched)'),
    (V, 'if parent is None:\n        return None', 'if False:\n        return None'),
    (V, 'if not isinstance(parent, dict) or not _text(parent.get("issuer")) or not _text(parent.get("subject")):',
        'if not isinstance(parent, dict) or not _text(parent.get("issuer")):'),
    (V, 'if not isinstance(parent, dict) or not _text(parent.get("issuer")) or not _text(parent.get("subject")):',
        'if not isinstance(parent, dict) or not _text(parent.get("subject")):'),
    (V, 'if not isinstance(parent, dict) or not _text(parent.get("issuer")) or not _text(parent.get("subject")):',
        'if not isinstance(parent, dict):'),
    (V, 'if parent["issuer"] != passport["issuer"]:', 'if False:'),
    (V, 'unresolvable = _parent(passport)\n    if unresolvable is not None:\n        return Verdict(DENY, "parent", unresolvable, signer_stake=stake)',
        'unresolvable = None\n    if unresolvable is not None:\n        return Verdict(DENY, "parent", unresolvable, signer_stake=stake)'),
    # -- bindings and ranking (sections 3.3, 9.2, 10) ---------------------------------------------------------------
    (V, 'if presenter is None:\n        return None', 'if False:\n        return None'),
    (V, 'if refused is not None:\n        return Verdict(DENY, "bindings", refused)', 'if False:\n        return Verdict(DENY, "bindings", refused)'),
    (V, 'if not _accepts(anchor, presenter):', 'if False:'),
    (V, 'if len(co) > 1:', 'if len(co) > 2:'),
    (V, 'if len(co) > 1:', 'if False:'),
    (V, 'if any(name not in order for name in co):', 'if False:'),
    (V, 'if any(name not in order for name in co):', 'if all(name not in order for name in co):'),
    (V, 'order[: order.index(anchor.issuer)]', 'order'),  # every ranked issuer counts, the lower ones included
    (V, 'if higher in co and not _unresolved(higher, presenter, answer, now_us):', 'if not _unresolved(higher, presenter, answer, now_us):'),
    (V, 'if higher in co and not _unresolved(higher, presenter, answer, now_us):', 'if higher in co and _unresolved(higher, presenter, answer, now_us):'),
    (V, 'if higher in co and not _unresolved(higher, presenter, answer, now_us):', 'if higher in co and False:'),
    (V, 'answer = asked.get(higher, passport_check.Unanswered("unreachable"))', 'answer = asked.get(higher)'),
    (V, 'order = anchors.rank.get(presenter.authority, ())', 'order = ()'),
    (V, 'pair = (presenter.authority, presenter.identifier)\n    if any((entry["authority"].get("id"), entry["identifier"]) == pair for entry in passport["bindings"]):',
        'pair = (presenter.authority, presenter.identifier)\n    if any(entry["identifier"] == presenter.identifier for entry in passport["bindings"]):'),
    (V, 'if any((entry["authority"].get("id"), entry["identifier"]) == pair for entry in passport["bindings"]):',
        'if any((entry["authority"].get("id"), entry["identifier"]) == pair for entry in passport["bindings"][:1]):'),
    (V, 'if refetched:\n        return Verdict(DENY, "bindings"', 'if False:\n        return Verdict(DENY, "bindings"'),
    (V, 'return Verdict(DENY, "bindings", "the presenter is not in bindings after the one refetch")',
        'return Verdict(REFETCH, "bindings", "the presenter is not in bindings after the one refetch")'),
    (V, 'higher_ranked if isinstance(higher_ranked, Mapping) else {}, now_us)', '{}, now_us)'),
    (V, 'return Verdict(ACCEPT, "revocation", "", passport, attributed, stake)', 'return Verdict(ACCEPT, "revocation", "", passport, None, stake)'),
    (V, 'return Verdict(ACCEPT, "revocation", "", passport, attributed, stake)', 'return Verdict(ACCEPT, "revocation", "", None, attributed, stake)'),
    (V, 'if anchor.grants is None:\n        return True\n    for grant in anchor.grants:', 'if anchor.grants is None:\n        return False\n    for grant in anchor.grants:'),
    (V, 'return grant.tenants is None or (presenter.tenant is not None and presenter.tenant in grant.tenants)',
        'return True'),
    (V, 'return grant.tenants is None or (presenter.tenant is not None and presenter.tenant in grant.tenants)',
        'return grant.tenants is None or presenter.tenant in grant.tenants or presenter.tenant is None'),
    (V, 'return grant.tenants is None or (presenter.tenant is not None and presenter.tenant in grant.tenants)',
        'return grant.tenants is not None and presenter.tenant in grant.tenants'),
    (V, 'if grant.authority == presenter.authority:', 'if grant.authority.startswith(presenter.authority):'),
    (V, 'if grant.authority == presenter.authority:', 'if presenter.authority.startswith(grant.authority):'),
    # -- the presenter's own fields (section 3.3) --------------------------------------------------------------------
    (V, 'if not isinstance(presenter, Presenter):\n        return "the presenter is not a Presenter"', 'if False:\n        return "the presenter is not a Presenter"'),
    (V, 'if presenter.authenticated is not True:', 'if not presenter.authenticated:'),
    (V, 'if presenter.authenticated is not True:', 'if False:'),
    (V, 'if not _one_of(presenter.resolved_by, RESOLVED_BY):', 'if False:'),
    (V, 'if not _one_of(presenter.resolved_by, RESOLVED_BY):', 'if not isinstance(presenter.resolved_by, str):'),
    (V, 'RESOLVED_BY: Final = frozenset({"authentication", "configured_mapping"})', 'RESOLVED_BY: Final = frozenset({"authentication"})'),
    (V, 'if not (_bounded(presenter.authority) and _ABSOLUTE_URI.fullmatch(presenter.authority)):',
        'if not _bounded(presenter.authority):'),
    (V, 'if not (_bounded(presenter.authority) and _ABSOLUTE_URI.fullmatch(presenter.authority)):',
        'if not (isinstance(presenter.authority, str) and _ABSOLUTE_URI.fullmatch(presenter.authority)):'),
    (V, 'if not _bounded(presenter.identifier):', 'if not _text(presenter.identifier):'),
    (V, 'if not _bounded(presenter.identifier):', 'if False:'),
    (V, 'if presenter.tenant is not None and not _text(presenter.tenant):', 'if False:'),
    (V, 'if presenter.tenant is not None and not _text(presenter.tenant):', 'if presenter.tenant is not None and not isinstance(presenter.tenant, str):'),
    # -- the higher-ranked answer's shape (section 9.2, Revocation Check v1 section 3.1) ----------------------------
    (V, 'if decision.code != "passport_check_identity_unresolved":\n        return False', 'if False:\n        return False'),
    (V, 'return (isinstance(body, dict) and body.get("reason") == UNRESOLVED_IDENTITY and body.get("revoked") is True',
        'return (body.get("reason") == UNRESOLVED_IDENTITY and body.get("revoked") is True'),
    (V, 'return (isinstance(body, dict) and body.get("reason") == UNRESOLVED_IDENTITY and body.get("revoked") is True',
        'return (isinstance(body, dict) and body.get("revoked") is True'),
    (V, 'and body.get("revoked") is True\n            and body.get("state_version") == 0', 'and body.get("state_version") == 0'),
    (V, 'and body.get("revoked") is True\n            and body.get("state_version") == 0', 'and body.get("revoked")\n            and body.get("state_version") == 0'),
    (V, 'and body.get("state_version") == 0 and body.get("revoked_scopes") == [])', 'and body.get("revoked_scopes") == [])'),
    (V, 'and body.get("state_version") == 0 and body.get("revoked_scopes") == [])', 'and body.get("state_version") == 0)'),
    (V, 'and body.get("state_version") == 0 and body.get("revoked_scopes") == [])', 'and body.get("state_version") in (0, 1) and body.get("revoked_scopes") == [])'),
    (V, 'asked={"authority": presenter.authority, "identifier": presenter.identifier}, held=None, answered_by=issuer,',
        'asked={"authority": presenter.authority, "identifier": presenter.identifier}, held=None, answered_by=presenter.authority,'),
    (V, 'applied=None, decided_at_us=now_us, reused=False, irreversible=False))  # fmt: skip\n    if decision.code',
        'applied=None, decided_at_us=now_us, reused=True, irreversible=False))  # fmt: skip\n    if decision.code'),
    # -- the status step (sections 7, 9.1) --------------------------------------------------------------------------
    (V, 'if not isinstance(uri, str) or not _status_allowed(uri, anchor, passport["subject"]):', 'if not isinstance(uri, str):'),
    (V, 'if not isinstance(uri, str) or not _status_allowed(uri, anchor, passport["subject"]):', 'if False:'),
    (V, 'if not isinstance(uri, str) or "#" in uri:\n        return None', 'if not isinstance(uri, str):\n        return None'),
    (V, 'if not mark or not _subject_query(query, subject):', 'if not _subject_query(query, subject):'),
    (V, 'if not mark or not _subject_query(query, subject):', 'if not mark:'),
    (V, 'if origin is None or not _plain_path(path):', 'if origin is None:'),
    (V, 'if origin is None or not _plain_path(path):', 'if not _plain_path(path):'),
    (V, 'path = urlsplit(base).path if origin is not None else ""', 'path = urlsplit(base).path.lower() if origin is not None else ""'),
    (V, 'if origin == _origin(anchor.issuer):\n        return True', 'if True:\n        return True'),
    (V, 'if configured is not None and configured[0] == origin:', 'if configured is not None:'),
    (V, 'if configured is not None and configured[0] == origin:', 'if configured is not None and configured[0][1] == origin[1]:'),
    (V, 'if not prefix or path == prefix or path.startswith(prefix + "/"):', 'if not prefix or path.startswith(prefix):'),
    (V, 'if not prefix or path == prefix or path.startswith(prefix + "/"):', 'if not prefix or path.startswith(prefix + "/"):'),
    (V, 'if not prefix or path == prefix or path.startswith(prefix + "/"):', 'if not prefix or path == prefix:'),
    (V, 'if not prefix or path == prefix or path.startswith(prefix + "/"):', 'if True:'),
    (V, 'if form is None:\n        return False\n    origin, path = form', 'if False:\n        return False\n    origin, path = form'),
    (V, 'name, equals, value = query.partition("=")\n    if "&" in query or not equals or name != "subject":',
        'name, equals, value = query.partition("=")\n    if not equals or name != "subject":'),
    (V, 'if "&" in query or not equals or name != "subject":', 'if "&" in query or name != "subject":'),
    (V, 'if "&" in query or not equals or name != "subject":', 'if "&" in query or not equals:'),
    (V, 'return value == SUBJECT_TOKEN or percent_decoded(value) == subject', 'return value == SUBJECT_TOKEN'),
    (V, 'return value == SUBJECT_TOKEN or percent_decoded(value) == subject', 'return percent_decoded(value) == subject'),
    (V, 'return value == SUBJECT_TOKEN or percent_decoded(value) == subject', 'return value == SUBJECT_TOKEN or percent_decoded(value) is not None'),
    (V, 'return value == SUBJECT_TOKEN or percent_decoded(value) == subject', 'return value == SUBJECT_TOKEN or subject in value'),
    (V, 'SUBJECT_TOKEN: Final = "{subject}"', 'SUBJECT_TOKEN: Final = "{subject"'),
    (V, 'return uri.replace(SUBJECT_TOKEN, quote(subject, safe=""))', 'return uri.replace(SUBJECT_TOKEN, quote(subject))'),
    (V, 'if not isinstance(uri, str) or not isinstance(subject, str):\n        return None', 'if not isinstance(uri, str):\n        return None'),
    (V, 'check = status.get("revocation_check") if isinstance(status, Mapping) else None\n    uri = check.get("uri") if isinstance(check, Mapping) else None',
        'check = status.get("revocation_check")\n    uri = check.get("uri") if isinstance(check, Mapping) else None'),
    # -- _plain_path and the URI readers ----------------------------------------------------------------------------
    (V, 'if path == "":\n        return True', 'if path == "":\n        return False'),
    (V, 'if not path.startswith("/"):\n        return False', 'if False:\n        return False'),
    (V, '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~]*")', '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~%]*")'),  # a percent sign
    (V, '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~]*")', '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~;]*")'),  # a semicolon
    (V, '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~]*")', '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~:@!$&\'()*+,=]*")'),
    (V, '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~]*")', '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~]+")'),  # no empty segment
    (V, '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~]*")', '_SEGMENT: Final = re.compile(r"[A-Za-z0-9\\-._~]*", re.ASCII | re.I)'),
    (V, 'and (segment == "" or segment.strip(".") != "")', 'and True'),  # a dots-only segment allowed
    (V, 'and (segment == "" or segment.strip(".") != "")', 'and (segment == "" or segment not in (".", ".."))'),  # only two dots refused
    (V, 'and (segment == "" or segment.strip(".") != "")', 'and segment.strip(".") != ""'),  # an empty segment refused
    (V, 'return all(_SEGMENT.fullmatch(segment) and', 'return any(_SEGMENT.fullmatch(segment) and'),
    (V, 'for segment in path[1:].split("/"))  # fmt: skip', 'for segment in path[1:].split("/")[:1])  # fmt: skip'),
    (V, 'if parts.query or parts.fragment or "#" in url or "?" in url or not _plain_path(parts.path):',
        'if parts.fragment or "#" in url or "?" in url or not _plain_path(parts.path):'),
    (V, 'if parts.query or parts.fragment or "#" in url or "?" in url or not _plain_path(parts.path):',
        'if parts.query or parts.fragment or "#" in url or not _plain_path(parts.path):'),
    (V, 'if parts.query or parts.fragment or "#" in url or "?" in url or not _plain_path(parts.path):',
        'if parts.query or parts.fragment or "?" in url or not _plain_path(parts.path):'),
    (V, 'if parts.query or parts.fragment or "#" in url or "?" in url or not _plain_path(parts.path):',
        'if parts.query or parts.fragment or "#" in url or "?" in url:'),
    (V, 'return origin, parts.path.rstrip("/")', 'return origin, parts.path'),
    (V, 'if not isinstance(url, str) or not _URI_CHARS.fullmatch(url):\n        return None', 'if not isinstance(url, str):\n        return None'),
    (V, 'if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:', 'if parts.scheme not in ("https", "http") or not parts.hostname or "@" in parts.netloc:'),
    (V, 'if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:', 'if parts.scheme != "https" or "@" in parts.netloc:'),
    (V, 'if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:', 'if parts.scheme != "https" or not parts.hostname:'),
    (V, 'return ("https", parts.hostname, 443 if port is None else port)', 'return ("https", parts.hostname, 443)'),
    (V, 'return ("https", parts.hostname, 443 if port is None else port)', 'return ("https", parts.hostname, port or 443)'),
    (V, '        port = parts.port\n    except ValueError:\n        return None', '        port = None\n    except ValueError:\n        return None'),
    (V, '_URI_CHARS: Final = re.compile(r"[A-Za-z0-9\\-._~:/?#\\[\\]@!$&\'()*+,;=%]+")', '_URI_CHARS: Final = re.compile(r"[A-Za-z0-9\\-._~:/?#\\[\\]@!$&\'()*+,;=% \\t\\r\\n]+")'),
    (V, '_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\\-]*:[^\\s]+")', '_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\\-]*:[^\\s]*")'),
    (V, '_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\\-]*:[^\\s]+")', '_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9+.\\-]*:[^\\s]+")'),
    (V, '_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\\-]*:[^\\s]+")', '_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\\-]*:.+")'),
    # -- percent_decoded --------------------------------------------------------------------------------------------
    (V, 'if not isinstance(value, str) or (value and not _URI_CHARS.fullmatch(value)) or _PERCENT_BAD.search(value):',
        'if not isinstance(value, str) or _PERCENT_BAD.search(value):'),
    (V, 'if not isinstance(value, str) or (value and not _URI_CHARS.fullmatch(value)) or _PERCENT_BAD.search(value):',
        'if not isinstance(value, str) or (value and not _URI_CHARS.fullmatch(value)):'),
    (V, '_PERCENT_BAD: Final = re.compile(r"%(?![0-9A-Fa-f]{2})")', '_PERCENT_BAD: Final = re.compile(r"%(?![0-9A-Fa-f])")'),
    (V, '_PERCENT_BAD: Final = re.compile(r"%(?![0-9A-Fa-f]{2})")', '_PERCENT_BAD: Final = re.compile(r"%(?![0-9]{2})")'),
    (V, 'raw.append(int(value[at + 1 : at + 3], 16))\n            at += 3', 'raw.append(int(value[at + 1 : at + 3], 16))\n            at += 2'),
    (V, 'raw.append(ord(value[at]))', 'raw.append(ord(value[at]) if value[at] != "+" else 32)'),  # plus read as a space
    (V, 'return raw.decode("utf-8")', 'return raw.decode("utf-8", errors="replace")'),
    (V, 'return raw.decode("utf-8")', 'return raw.decode("latin-1")'),
    # -- the issuer's signing step (section 4) ----------------------------------------------------------------------
    (V, 'if not exact_int(now_us):\n        raise TypeError("sign takes an integer instant")', 'if False:\n        raise TypeError("sign takes an integer instant")'),
    (V, 'if "signatures" in body:\n        raise ValueError("the Passport to sign already carries signatures")', 'if False:\n        raise ValueError("the Passport to sign already carries signatures")'),
    (V, 'if problem is not None:\n        raise ValueError(problem)', 'if False:\n        raise ValueError(problem)'),
    (V, 'if micros(body["valid_to"]) <= now_us:', 'if micros(body["valid_to"]) < now_us:'),
    (V, 'if micros(body["valid_to"]) <= now_us:', 'if False:'),
    (V, 'unresolvable = _parent(body)\n    if unresolvable is not None:\n        raise ValueError(unresolvable)',
        'unresolvable = None\n    if unresolvable is not None:\n        raise ValueError(unresolvable)'),
    (V, 'if _status_form(check.get("uri") if isinstance(check, dict) else None, body["subject"]) is None:', 'if False:'),
    (V, 'if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):',
        'if not isinstance(private_key, ec.EllipticCurvePrivateKey):'),
    (V, 'if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):',
        'if not isinstance(private_key.curve, ec.SECP256R1):'),
    (V, 'if not _text(kid) or not isinstance(typ, str):', 'if not isinstance(typ, str):'),
    (V, 'if not _text(kid) or not isinstance(typ, str):', 'if not _text(kid):'),
    (V, 'r.to_bytes(32) + s.to_bytes(32)', 's.to_bytes(32) + r.to_bytes(32)'),
    (V, 'read = _signature(canonical(body), own)\n    if isinstance(read, str):\n        raise ValueError(f"the verifier would reject this Passport: {read}")',
        'read = None'),
    (V, 'protected = _b64url(canonical({"alg": ALG, "kid": kid, "typ": typ}))', 'protected = _b64url(canonical({"alg": ALG, "kid": kid}))'),
    (V, 'return _b64url(hashlib.sha256(canonical({k: v for k, v in passport.items() if k != "signatures"})).digest())',
        'return _b64url(hashlib.sha256(canonical(dict(passport))).digest())'),
    (V, 'return _b64url(hashlib.sha256(canonical({k: v for k, v in passport.items() if k != "signatures"})).digest())',
        'return hashlib.sha256(canonical({k: v for k, v in passport.items() if k != "signatures"})).hexdigest()'),
    (V, 'return {authority: tuple(order) for authority in authorities}', 'return {authority: tuple(order)[:1] for authority in authorities}'),
    # -- Anchors, Key and JWKS (sections 9.1, 9.2) ------------------------------------------------------------------
    (V, 'if not isinstance(self.issuers, Mapping) or not isinstance(self.rank, Mapping):', 'if not isinstance(self.issuers, Mapping):'),
    (V, 'if not isinstance(name, str) or not isinstance(anchor, IssuerAnchor) or anchor.issuer != name:',
        'if not isinstance(name, str) or not isinstance(anchor, IssuerAnchor):'),
    (V, 'if not isinstance(name, str) or not isinstance(anchor, IssuerAnchor) or anchor.issuer != name:',
        'if not isinstance(name, str) or anchor.issuer != name:'),
    (V, '            _check_anchor(anchor)\n', '            pass\n'),
    (V, 'if not (isinstance(authority, str) and _ABSOLUTE_URI.fullmatch(authority)):', 'if not isinstance(authority, str):'),
    (V, 'if not (isinstance(authority, str) and _ABSOLUTE_URI.fullmatch(authority)):', 'if False:'),
    (V, 'if not isinstance(order, tuple) or not all(isinstance(issuer, str) for issuer in order):', 'if not isinstance(order, tuple):'),
    (V, 'if not isinstance(order, tuple) or not all(isinstance(issuer, str) for issuer in order):', 'if not all(isinstance(issuer, str) for issuer in order):'),
    (V, 'if len(set(order)) != len(order) or any(issuer not in self.issuers for issuer in order):', 'if any(issuer not in self.issuers for issuer in order):'),
    (V, 'if len(set(order)) != len(order) or any(issuer not in self.issuers for issuer in order):', 'if len(set(order)) != len(order):'),
    (V, 'if _origin(name) is None:\n        raise AnchorsInvalid(f"issuer {name!r} is not an https URL")',
        'if False:\n        raise AnchorsInvalid(f"issuer {name!r} is not an https URL")'),
    (V, 'if not isinstance(anchor.keys, Mapping):', 'if False:'),
    (V, 'if not isinstance(key, Key) or not _text(kid) or key.kid != kid or key.alg != ALG:', 'if not isinstance(key, Key) or key.kid != kid or key.alg != ALG:'),
    (V, 'if not isinstance(key, Key) or not _text(kid) or key.kid != kid or key.alg != ALG:', 'if not isinstance(key, Key) or not _text(kid) or key.alg != ALG:'),
    (V, 'if not isinstance(key, Key) or not _text(kid) or key.kid != kid or key.alg != ALG:', 'if not isinstance(key, Key) or not _text(kid) or key.kid != kid:'),
    (V, 'if not isinstance(key, Key) or not _text(kid) or key.kid != kid or key.alg != ALG:', 'if not _text(kid) or key.kid != kid or key.alg != ALG:'),
    (V, 'if not isinstance(key.public, ec.EllipticCurvePublicKey) or not isinstance(key.public.curve, ec.SECP256R1):', 'if not isinstance(key.public, ec.EllipticCurvePublicKey):'),
    (V, 'if not isinstance(key.public, ec.EllipticCurvePublicKey) or not isinstance(key.public.curve, ec.SECP256R1):', 'if not isinstance(key.public.curve, ec.SECP256R1):'),
    (V, 'if not isinstance(anchor.responders, tuple):', 'if False:'),
    (V, 'if _responder_prefix(responder) is None:', 'if False:'),
    (V, 'if anchor.grants is None:\n        return\n    if not isinstance(anchor.grants, tuple):', 'if anchor.grants is None:\n        return\n    if False:'),
    (V, 'if not isinstance(grant, Grant) or not isinstance(grant.authority, str):', 'if not isinstance(grant, Grant):'),
    (V, 'if not _ABSOLUTE_URI.fullmatch(grant.authority) or grant.authority in seen:', 'if grant.authority in seen:'),
    (V, 'if not _ABSOLUTE_URI.fullmatch(grant.authority) or grant.authority in seen:', 'if not _ABSOLUTE_URI.fullmatch(grant.authority):'),
    (V, 'if tenants is not None and not (isinstance(tenants, frozenset) and all(_text(t) for t in tenants)):', 'if False:'),
    (V, 'if tenants is not None and not (isinstance(tenants, frozenset) and all(_text(t) for t in tenants)):',
        'if tenants is not None and not isinstance(tenants, frozenset):'),
    (V, 'if tenants is not None and not (isinstance(tenants, frozenset) and all(_text(t) for t in tenants)):',
        'if tenants is not None and not all(_text(t) for t in tenants):'),
    (V, 'if not isinstance(jwk, Mapping):\n        raise AnchorsInvalid("a JWK is not an object")', 'if False:\n        raise AnchorsInvalid("a JWK is not an object")'),
    (V, 'if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or alg != ALG or not isinstance(kid, str) or not kid:',
        'if jwk.get("crv") != "P-256" or alg != ALG or not isinstance(kid, str) or not kid:'),
    (V, 'if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or alg != ALG or not isinstance(kid, str) or not kid:',
        'if jwk.get("kty") != "EC" or alg != ALG or not isinstance(kid, str) or not kid:'),
    (V, 'if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or alg != ALG or not isinstance(kid, str) or not kid:',
        'if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or not isinstance(kid, str) or not kid:'),
    (V, 'if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or alg != ALG or not isinstance(kid, str) or not kid:',
        'if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or alg != ALG or not isinstance(kid, str):'),
    (V, 'coordinates = public_jwk(jwk)', 'coordinates = {"x": unb64url(jwk["x"]), "y": unb64url(jwk["y"])}'),  # the private-member refusal dropped
    (V, 'except PrivateKeyMaterial as exc:\n        raise AnchorsInvalid(f"JWK {kid!r} carries a private key") from exc\n    except ValueError as exc:',
        'except ValueError as exc:'),
    (V, 'if not isinstance(entries, list):\n        raise AnchorsInvalid("a JWKS has no keys array")', 'if False:\n        raise AnchorsInvalid("a JWKS has no keys array")'),
    (V, 'if key.kid in found:\n            raise AnchorsInvalid(f"kid {key.kid!r} appears twice")', 'if False:\n            raise AnchorsInvalid(f"kid {key.kid!r} appears twice")'),
    # -- the responder: the query (Revocation Check v1 section 4) ---------------------------------------------------
    (R, 'if not isinstance(query, str) or not _QUERY.fullmatch(query):', 'if not isinstance(query, str):'),
    (R, 'if not isinstance(query, str) or not _QUERY.fullmatch(query):', 'if not _QUERY.fullmatch(query):'),
    (R, '_QUERY: Final = re.compile(r"[A-Za-z0-9\\-._~!$&\'()*+,;=:@/?%]+")', '_QUERY: Final = re.compile(r"[A-Za-z0-9\\-._~!$&\'()*+,;=:@/?%#]+")'),
    (R, '_QUERY: Final = re.compile(r"[A-Za-z0-9\\-._~!$&\'()*+,;=:@/?%]+")', '_QUERY: Final = re.compile(r"[A-Za-z0-9\\-._~!$&\'()*+,;=:@/?%\\[\\]]+")'),
    (R, '_QUERY: Final = re.compile(r"[A-Za-z0-9\\-._~!$&\'()*+,;=:@/?%]+")', '_QUERY: Final = re.compile(r"[A-Za-z0-9\\-._~!$&\'()*+,;=:@/?%]*")'),
    (R, 'for member in query.split("&"):', 'for member in query.split("&")[:2]:'),
    (R, 'if not equals or not key or not text or key in found:', 'if not key or not text or key in found:'),
    (R, 'if not equals or not key or not text or key in found:', 'if not equals or not text or key in found:'),
    (R, 'if not equals or not key or not text or key in found:', 'if not equals or not key or key in found:'),
    (R, 'if not equals or not key or not text or key in found:', 'if not equals or not key or not text:'),  # a repeated parameter keeps the last
    (R, 'key, text = percent_decoded(name), percent_decoded(value)', 'key, text = name, value'),
    (R, 'if values is None:\n        return _bad()', 'if False:\n        return _bad()'),
    (R, 'if names == _BY_SUBJECT:', 'if "subject" in names:'),
    (R, 'if names == _BY_IDENTITY and by_identity:', 'if names == _BY_IDENTITY:'),
    (R, 'if names == _BY_IDENTITY and by_identity:', 'if names >= _BY_IDENTITY and by_identity:'),
    (R, 'if subject not in records:\n            return _ok(_body(subject, _State(True, 0, 0, "no_passport_issued"), now), max_age_s)',
        'if False:\n            return _ok(_body(subject, _State(True, 0, 0, "no_passport_issued"), now), max_age_s)'),
    (R, 'return _ok(_body(subject, _State(True, 0, 0, "no_passport_issued"), now), max_age_s)',
        'return _ok(_body(subject, _State(True, 0, 1, "no_passport_issued"), now), max_age_s)'),
    (R, 'return _ok(_body(None, resolved, now), max_age_s)', 'return _bad()'),
    (R, 'return _ok(_body(resolved, _state(records, resolved, now_us), now), max_age_s)', 'return _ok(_body(None, _state(records, resolved, now_us), now), max_age_s)'),
    (R, 'now_us = micros(now)\n', 'now_us = micros(now) + 1_000_000_000\n'),
    (R, 'return Reply(400, (), b"")', 'return Reply(404, (), b"")'),
    (R, '("Cache-Control", f"max-age={max_age_s}")', '("Cache-Control", f"max-age={max_age_s}, public")'),
    (R, '("Content-Type", "application/json")', '("Content-Type", "text/plain")'),
    (R, 'json.dumps(body, ensure_ascii=False, separators=(",", ":"))', 'json.dumps(body, ensure_ascii=True, separators=(",", ":"))'),
    (R, 'DEFAULT_MAX_AGE_S: Final = 60', 'DEFAULT_MAX_AGE_S: Final = 600'),
    # -- the responder: one subject's own state (sections 5.2, 5.5 to 5.7) -------------------------------------------
    (R, 'if not record.issued:\n        return _State(True, 0, 0, "no_passport_issued")', 'if False:\n        return _State(True, 0, 0, "no_passport_issued")'),
    (R, 'return _State(True, 0, 0, "no_passport_issued")\n    # A row', 'return _State(True, 1, 0, "no_passport_issued")\n    # A row'),
    (R, 'row.lifted_at_us is None or row.lifted_at_us > now_us', 'row.lifted_at_us is None or row.lifted_at_us >= now_us'),
    (R, 'row.lifted_at_us is None or row.lifted_at_us > now_us', 'row.lifted_at_us is None'),
    (R, 'row.lifted_at_us is None or row.lifted_at_us > now_us', 'True'),
    (R, 'latest = max(active, key=lambda row: row.created_at_us)', 'latest = min(active, key=lambda row: row.created_at_us)'),
    (R, 'latest = max(active, key=lambda row: row.created_at_us)', 'latest = active[0]'),
    (R, 'if active:\n        latest', 'if False:\n        latest'),
    (R, 'return _State(True, record.floor, record.state_version, latest.reason)', 'return _State(True, record.floor, record.state_version, "withdrawn_by_operator")'),
    (R, 'current = [p for p in record.issued if not p.superseded]', 'current = list(record.issued)'),
    (R, 'if not current or all(p.valid_to_us is not None and p.valid_to_us <= now_us for p in current):',
        'if all(p.valid_to_us is not None and p.valid_to_us <= now_us for p in current):'),
    (R, 'if not current or all(p.valid_to_us is not None and p.valid_to_us <= now_us for p in current):',
        'if not current or any(p.valid_to_us is not None and p.valid_to_us <= now_us for p in current):'),
    (R, 'if not current or all(p.valid_to_us is not None and p.valid_to_us <= now_us for p in current):',
        'if not current or all(p.valid_to_us is not None and p.valid_to_us < now_us for p in current):'),
    (R, 'if not current or all(p.valid_to_us is not None and p.valid_to_us <= now_us for p in current):',
        'if not current or all(p.valid_to_us is None or p.valid_to_us <= now_us for p in current):'),
    (R, 'if not current or all(p.valid_to_us is not None and p.valid_to_us <= now_us for p in current):',
        'if not current:'),
    (R, 'return _State(False, record.floor, record.state_version, "revision_withdrawn" if record.floor > 1 else None)',
        'return _State(False, record.floor, record.state_version, None)'),
    (R, 'return _State(False, record.floor, record.state_version, "revision_withdrawn" if record.floor > 1 else None)',
        'return _State(False, record.floor, record.state_version, "revision_withdrawn" if record.floor >= 1 else None)'),
    (R, 'return _State(False, record.floor, record.state_version, "revision_withdrawn" if record.floor > 1 else None)',
        'return _State(False, 1, record.state_version, "revision_withdrawn" if record.floor > 1 else None)'),
    (R, 'if state.reason is not None:\n        body["reason"] = state.reason', 'body["reason"] = state.reason'),
    (R, 'if state.reason is not None:\n        body["reason"] = state.reason', 'if False:\n        body["reason"] = state.reason'),
    # -- the responder: the parent chain (section 3.2) ----------------------------------------------------------------
    (R, 'if parent is UNRESOLVABLE or not isinstance(parent, str) or parent not in records or parent in chain:',
        'if not isinstance(parent, str) or parent not in records or parent in chain:'),
    (R, 'if parent is UNRESOLVABLE or not isinstance(parent, str) or parent not in records or parent in chain:',
        'if parent is UNRESOLVABLE or parent not in records or parent in chain:'),
    (R, 'if parent is UNRESOLVABLE or not isinstance(parent, str) or parent not in records or parent in chain:',
        'if parent is UNRESOLVABLE or not isinstance(parent, str) or parent in chain:'),
    (R, 'if parent is UNRESOLVABLE or not isinstance(parent, str) or parent not in records or parent in chain:',
        'if parent is UNRESOLVABLE or not isinstance(parent, str) or parent not in records:'),
    (R, 'above: _State | None = _State(True, 0, 0, "parent_revoked") if broken else None', 'above: _State | None = None'),
    (R, 'above: _State | None = _State(True, 0, 0, "parent_revoked") if broken else None', 'above: _State | None = _State(True, 0, 0, "parent_revoked")'),
    (R, 'above = _State(own.revoked or above.revoked, own.floor, own.version + above.version, reason)',
        'above = _State(own.revoked and above.revoked, own.floor, own.version + above.version, reason)'),
    (R, 'above = _State(own.revoked or above.revoked, own.floor, own.version + above.version, reason)',
        'above = _State(own.revoked, own.floor, own.version + above.version, reason)'),
    (R, 'above = _State(own.revoked or above.revoked, own.floor, own.version + above.version, reason)',
        'above = _State(own.revoked or above.revoked, own.floor, own.version, reason)'),
    (R, 'above = _State(own.revoked or above.revoked, own.floor, own.version + above.version, reason)',
        'above = _State(own.revoked or above.revoked, max(own.floor, above.floor), own.version + above.version, reason)'),
    (R, 'reason = own.reason if own.revoked else "parent_revoked" if above.revoked else own.reason',
        'reason = own.reason if own.revoked else own.reason'),
    (R, 'reason = own.reason if own.revoked else "parent_revoked" if above.revoked else own.reason',
        'reason = "parent_revoked" if above.revoked else own.reason'),
    (R, 'chain.append(parent)', 'chain.append(parent)\n        if len(chain) > 2:\n            break'),
    (R, 'for subject in reversed(chain):', 'for subject in chain:'),
    # -- the responder: answering by identity (section 3.1) -----------------------------------------------------------
    (R, 'if not _ABSOLUTE_URI.fullmatch(authority):\n        return _State(True, 0, 0, "unresolved_identity")', 'if False:\n        return _State(True, 0, 0, "unresolved_identity")'),
    (R, 'if not _ABSOLUTE_URI.fullmatch(authority):\n        return _State(True, 0, 0, "unresolved_identity")',
        'if not _ABSOLUTE_URI.match(authority):\n        return _State(True, 0, 0, "unresolved_identity")'),
    (R, 'active = {name for name, record in records.items() for b in record.bindings\n              if not b.withdrawn and b.authority_id == authority and b.identifier == identifier}',
        'active = [name for name, record in records.items() for b in record.bindings\n              if not b.withdrawn and b.authority_id == authority and b.identifier == identifier]'),
    (R, 'if not b.withdrawn and b.authority_id == authority and b.identifier == identifier}',
        'if not b.withdrawn and authority.startswith(b.authority_id) and b.identifier == identifier}'),
    (R, 'if not b.withdrawn and b.authority_id == authority and b.identifier == identifier}',
        'if not b.withdrawn and b.authority_id.startswith(authority) and b.identifier == identifier}'),
    (R, 'withdrawn = any(b.withdrawn and b.authority_id == authority and b.identifier == identifier',
        'withdrawn = any(b.withdrawn and authority.startswith(b.authority_id) and b.identifier == identifier'),
    (R, 'if not b.withdrawn and b.authority_id == authority and b.identifier == identifier}', 'if b.authority_id == authority and b.identifier == identifier}'),
    (R, 'if not b.withdrawn and b.authority_id == authority and b.identifier == identifier}', 'if not b.withdrawn and b.identifier == identifier}'),
    (R, 'if not b.withdrawn and b.authority_id == authority and b.identifier == identifier}', 'if not b.withdrawn and b.authority_id == authority}'),
    (R, 'if len(active) == 1:\n        return next(iter(active))', 'if len(active) >= 1:\n        return next(iter(active))'),
    (R, 'if len(active) > 1:\n        return _State(True, 0, 0, "ambiguous_identity")', 'if False:\n        return _State(True, 0, 0, "ambiguous_identity")'),
    (R, 'return _State(True, 0, 0, "ambiguous_identity")', 'return _State(True, 0, 0, "unresolved_identity")'),
    (R, 'withdrawn = any(b.withdrawn and b.authority_id == authority and b.identifier == identifier', 'withdrawn = any(b.withdrawn and b.identifier == identifier'),
    (R, 'withdrawn = any(b.withdrawn and b.authority_id == authority and b.identifier == identifier', 'withdrawn = any(b.withdrawn and b.authority_id == authority'),
    (R, 'return _State(True, 0, 0, "binding_revoked" if withdrawn else "unresolved_identity")', 'return _State(True, 0, 0, "unresolved_identity")'),
    (R, 'return _State(True, 0, 0, "binding_revoked" if withdrawn else "unresolved_identity")', 'return _State(True, 0, 1, "binding_revoked" if withdrawn else "unresolved_identity")'),
    # -- the stake step: the configuration (StakeTable, IssuerAnchor.entity, Anchors.stake) ---------------------------
    (V, 'return isinstance(value, str) and 0 < len(value) <= MAX_REFERENCE', 'return isinstance(value, str) and 0 < len(value) <= MAX_REFERENCE + 1'),
    (V, 'return isinstance(value, str) and 0 < len(value) <= MAX_REFERENCE', 'return isinstance(value, str) and len(value) <= MAX_REFERENCE'),
    (V, 'return isinstance(value, frozenset) and all(_reference(ref) for ref in value)', 'return all(_reference(ref) for ref in value)'),
    (V, 'if not _references(self.own) or not _references(self.independent):', 'if not _references(self.independent):'),
    (V, 'if not _references(self.own) or not _references(self.independent):', 'if not _references(self.own):'),
    (V, 'if not isinstance(table, Mapping) or not all(_reference(k) and _references(v) for k, v in table.items()):',
        'if not isinstance(table, Mapping) or not all(_references(v) for k, v in table.items()):'),
    (V, 'if not isinstance(table, Mapping) or not all(_reference(k) and _references(v) for k, v in table.items()):',
        'if not isinstance(table, Mapping) or not all(_reference(k) for k, v in table.items()):'),
    (V, 'if other in self.aliases or other in entity:', 'if other in entity:'),  # an alias that is an entity
    (V, 'if other in self.aliases or other in entity:', 'if other in self.aliases:'),  # the alias of two
    (V, '(self.entity_of(other), self.entity_of(name))))', '(self.entity_of(name), self.entity_of(other))))'),  # one-sided
    (V, 'if not self.independent.isdisjoint(entity):', 'if False:'),
    (V, 'if not independent.isdisjoint(own) or not independent.isdisjoint(party for party, _ in links):',
        'if not independent.isdisjoint(party for party, _ in links):'),
    (V, 'if not independent.isdisjoint(own) or not independent.isdisjoint(party for party, _ in links):',
        'if not independent.isdisjoint(own):'),
    (V, 'own = frozenset(self.entity_of(ref) for ref in self.own)', 'own = self.own'),
    (V, 'if anchor.entity is not None and not _reference(anchor.entity):', 'if False:'),
    (V, 'if self.stake is not None and not isinstance(self.stake, StakeTable):', 'if False:'),
    # -- the stake step: the parties a Passport names -----------------------------------------------------------------
    (V, '        if _reference(entity):\n            return entity', '        if isinstance(entity, str):\n            return entity'),
    (V, 'hidden = ref is None', 'hidden = False'),
    (V, 'subject_vendor = True', 'subject_vendor = False'),
    (V, 'if not isinstance(found, list):\n            hidden = True', 'if not isinstance(found, list):\n            hidden = False'),
    (V, 'if ref is None:\n                    hidden = True', 'if False:\n                    hidden = True'),
    # -- the stake step: the derivation ---------------------------------------------------------------------------------
    (V, 'signer = table.entity_of(entity)', 'signer = entity'),
    (V, 'named = frozenset(table.entity_of(ref) for ref in refs)', 'named = refs'),
    (V, 'if signer in table._own_entities or signer in named:', 'if signer in named:'),
    (V, 'if signer in table._own_entities or signer in named:', 'if signer in table._own_entities:'),
    (V, 'if hidden:\n        return UNDETERMINED', 'if False:\n        return UNDETERMINED'),
    (V, 'if any((signer, party) in table._partner_links for party in named):', 'if False:'),
    (V, 'if signer in table._independent_entities and (subject_vendor or passport.get("issuance_class") == "owned"):',
        'if signer in table._independent_entities:'),
    (V, 'if signer in table._independent_entities and (subject_vendor or passport.get("issuance_class") == "owned"):',
        'if subject_vendor or passport.get("issuance_class") == "owned":'),
    (V, 'if signer in table._independent_entities and (subject_vendor or passport.get("issuance_class") == "owned"):',
        'if signer in table._independent_entities and (subject_vendor or passport.get("issuance_class") != "proxy"):'),
    (V, 'if signer in table._independent_entities and (subject_vendor or passport.get("issuance_class") == "owned"):',
        'if signer in table._independent_entities and passport.get("issuance_class") == "owned":'),
    # -- the stake step: the declared value, the bound and the verdicts ---------------------------------------------------
    (V, 'return True, (value if _one_of(value, SIGNER_STAKES) else None)', 'return True, value'),
    (V, 'if declared and value is None:\n        return STAKE_VALUE_UNKNOWN', 'if False:\n        return STAKE_VALUE_UNKNOWN'),
    (V, 'if declared and value != stake:\n        return STAKE_MISMATCH', 'if False:\n        return STAKE_MISMATCH'),
    (V, 'if declared and value != stake:\n        return STAKE_MISMATCH', 'if declared and value != stake and stake != UNDETERMINED:\n        return STAKE_MISMATCH'),
    (V, 'if bound is None:\n        return None', 'if bound is None or stake == "self":\n        return None'),
    (V, 'return STAKE_UNDETERMINED', 'return STAKE_EXCEEDS_POLICY'),
    (V, 'if _STAKE_STRENGTH[stake] > _STAKE_STRENGTH[bound]:', 'if _STAKE_STRENGTH[stake] >= _STAKE_STRENGTH[bound]:'),
    (V, 'STAKE_BOUNDS: Final = frozenset({"none", "partner"})', 'STAKE_BOUNDS: Final = frozenset({"none", "partner", "self"})'),
    (V, 'if max_signer_stake is not None and not _one_of(max_signer_stake, STAKE_BOUNDS):', 'if False:'),
    (V, 'return Verdict(REJECT, "stake", refusal, signer_stake=stake)', 'return Verdict(REJECT, "stake", refusal, signer_stake=None)'),
    (V, 'return replace(attributed, signer_stake=stake)', 'return attributed'),
    (V, 'return Verdict(ACCEPT, "revocation", "", passport, attributed, stake)', 'return Verdict(ACCEPT, "revocation", "", passport, attributed, None)'),
    (V, '    declared, value = _declared_stake(body["business_context"])\n    if declared and value is None:',
        '    declared, value = _declared_stake(body["business_context"])\n    if False:'),
]
assert all(old != new for _, old, new in MUTANTS), "a mutant that replaces a text with itself is no mutant"


def _env(src: str) -> dict[str, str]:
    """The environment of every test process, control and mutant alike: ``src`` first on the import path, and no bytecode
    written, so a cached module of the previous mutant never stands in for the source just written and a run never
    writes into the tree it reads."""
    path = [entry for entry in (src, *os.environ.get("PYTHONPATH", "").split(os.pathsep)) if entry]
    return {**os.environ, "PYTHONPATH": os.pathsep.join(path), "PYTHONDONTWRITEBYTECODE": "1"}


def run_tests(root: Path, tests: tuple[str, ...] | None = None, *, env: dict[str, str] | None = None,
              timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    """The role tests in ``root`` (or the files in ``tests``) in one process held to the memory cap."""
    argv = [sys.executable, "-c", _LAUNCHER, str(MEMORY_CAP_BYTES), str(MEMORY_RESERVE_BYTES), "-q", "-x", "-p",
            "no:cacheprovider", *(TESTS if tests is None else tests)]
    return subprocess.run(argv, cwd=root, env=_env(str(root / "src")) if env is None else env, capture_output=True,
                          encoding="utf-8", errors="replace", check=False, timeout=timeout)


def verdict(returncode: int) -> str:
    """What one test run says about its mutant, read from the launcher's status and from nothing else.

    Only a run in which pytest finished (status 100, 101 or 110) is a verdict of the tests; any other status is an ERROR,
    which is not a kill: a collection error, an internal error, no test collected, a crash, a SIGKILL.
    """
    return _STATUS.get(returncode) or f"ERROR rc={returncode}"


def control(root: Path, src: str, label: str) -> str | None:
    """None when the unmutated role tests pass in ``root`` under the cap and the environment of ``src``, else why not."""
    try:
        done = run_tests(root, env=_env(src), timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return f"CONTROL red in {label}: the unmutated tests ran past {TIMEOUT_S} s"
    if done.returncode == 100:
        return None
    tail = "\n".join((done.stdout + done.stderr).splitlines()[-20:])
    return (f"CONTROL red in {label}: the unmutated tests do not pass under a {MEMORY_CAP_BYTES >> 20} MiB cap "
            f"(status {done.returncode})\n{tail}")


def green(root: Path, src: str | None = None, label: str | None = None) -> bool:
    """True when the role tests pass in ``root`` (the environment of its own ``src``): the unmutated control."""
    why = control(root, str(root / "src") if src is None else src, str(root) if label is None else label)
    if why is not None:
        print(why, flush=True)
    return why is None


# ---- the registry of equivalent mutants: identity, premises, callers, witnesses ----------------------------------------------

_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_HEX = re.compile(r"[0-9a-f]{64}")
_KEYS = frozenset({"path", "scope", "before", "after", "holder", "class", "reason", "premises", "callsites", "witness"})
#: The grammar of every string of the registry, which is what ``entry_text`` writes and nothing else. Each is ASCII
#: (``entry_text`` writes no other byte), so a text has one spelling; no field is blank or padded.
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_DOTTED = rf"{_IDENT}(?:\.{_IDENT})*"
_NAME = re.compile(_IDENT)
_SCOPE = re.compile(rf"<module>|{_DOTTED}")
_PATH = re.compile(rf"src(?:/{_IDENT})+\.py")
_SITE = re.compile(rf"(?:<package>|{_DOTTED}):(?:<module>|{_DOTTED})")
_DIST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+!_-]*")
_PROSE = re.compile(r"[!-~](?:[ -~]*[!-~])?")

#: The entries a reviewer has judged: each identity (path:scope:before:after) and the digest of the WHOLE entry as it was
#: read (``entry_digest``: every field, its premises, call sites, reason and witness). The registry holds exactly these, in
#: ascending mutant number, each unchanged: an entry with a premise dropped, a call-site set cut or another witness is a
#: claim nobody reviewed. A new or changed entry is a diff here and in the registry, so whoever verifies the change reads
#: both. A premise of the code that moves is drift (EQUIVALENT_DRIFT), never a change of the entry.
REVIEWED: dict[str, str] = {
    "src/probity_records/ai_passport.py:_signature:2b20463a99f804bd94fbf15cb082b98895d4d6c647fbd035eea15961fafa65ad:3109432ef6caa05debd27ca518cc3844e3ef82831885d51bfee216f725635543": "6e7d5b0a2e32306b6b279edadfb80be8b6b5720ac7b980a86bbbb1b1e3282df0",
    "src/probity_records/ai_passport.py:_admitted:4346f619b28f95ec1d9ab0f2d8a07fcab15b2981dcb7583eb2fd6d3f814edec9:619b1ba17bdb9b17ec7fbf0c19088476101aeaa0b6edeb72c91fd8cbdad55549": "bf4599e56f068bddcf2b3ee26b8e820ab1d516160016531a013fa407b1a9f175",
    "src/probity_records/ai_passport.py:_admitted:4346f619b28f95ec1d9ab0f2d8a07fcab15b2981dcb7583eb2fd6d3f814edec9:d721c43df3dde7c01589b0f0598e4249d186c2702bb0c6803f458d6076286226": "36215c207abe3f27b0d509f715c1df4da6fa9a570a5df8a3948802c014d395c5",
    "src/probity_records/ai_passport.py:members_of:0af2c638374d8d803326ea6130910089eb532a97bc9191fe2685c3cc92327c30:52731601aba0dd266779f66753e61b95be67399b328be3a70f49e79aa55b0e0a": "b21de3448a17cad2d80dbd90c86920b4476c37d7f84b792dbadad4e3d58f2f8c",
    "src/probity_records/ai_passport.py:members_of:7a7b50c6ade254a0a2e931144545859242857ed41504788e81fc506abbf99fde:42de3db6b971f293edd7cc24b2385321f77a52f618da20aca88219f9977ba650": "e238fc67387b1451212c802cc8f1efeee9039ffcb02ab48e430f840a171c3d2e",
    "src/probity_records/ai_passport.py:_bindings:a7f419ea6e16bc38629ac079a24687fb3b80cdba6f8c3642379e60fdd86581b9:2cf57cd003e6833705ce8c3223748efd202043c2d4fea5742841d5fdc7e9a8c8": "90f1e6067431f0a75f9b8aaf25de09df0efa5cb7a5ab1732f9944ae4d2e17d8e",
    "src/probity_records/ai_passport.py:_unresolved:700105df0545b9de5bb12dd0d4a4d20f07a48735af0e86aab2c34f204979ff93:8e8c66470f3d1d013d32c97aa70ef37e43887e6f4171432e8ac3df6667d5457c": "f8b8bb0eada56a2a03eb0d33d6e356aea49e254c713e0901eb4132937584606e",
    "src/probity_records/ai_passport.py:_unresolved:700105df0545b9de5bb12dd0d4a4d20f07a48735af0e86aab2c34f204979ff93:21831d6e374ebef7960c4952f5d21283a8b216b9e21d7ddd5f5020b5dfb98ac9": "643acb269d9128e247b135a4bd974452ab483a09de9cfa840ed14f82b4225b0e",
    "src/probity_records/ai_passport.py:_status_form:ad443caa573b9be43fe13e68cc4ab5b9dcab94b0c3ff91e3e2c55e8e28bdf2ba:3b71b380726bb522ac94103fda3706feeb038dd027d5fe2728986bf41daf2d48": "d186e488b3553167fa0cc94724968da115beeb9ef2cb247bffe37d80e8852bd1",
    "src/probity_records/ai_passport.py:_subject_query:93ab80c869506ce5279b22f33cdd8f29c799fc1032f5f79206f095a583cb6278:30a74443c838db7bf4d5eaf63a3bd0d444a86c663aa6ce998f2ec17dc66ed069": "da3cf920f85c3d7a0bc6cbdb3727f343ca2d5eed1696053a38788cd05d856174",
    "src/probity_records/ai_passport.py:_plain_path:70867bf1aadd082ebf311d31ce65b992bb10fdf3e9411bad19174cf5d96f80cf:139e859936a7240d6646a3633e9e99005fac3b2f2ba17c531dccd995a3e1eaeb": "f5e9053a4ce9f70571caf78d84508a80e73c0fff66895bb8c36e3b6c9cfd9db3",
    "src/probity_records/ai_passport.py:_SEGMENT:07fcfbe10b6f2501e8e115de2e059b28d75d31209feb8ebd3caaaa6e325dde0f:6ebb92038b5765735de407f8f53fcbd4e9e3e6bbf70e7bf56d73b1d3c9c0b7fd": "fcbbbf664f9dce96ebcc8f832ff250be0e89523b1d45b53f277355057802356b",
    "src/probity_records/ai_passport.py:_responder_prefix:51562be888e89d61be516c2820827e60a43f2520679c4467054007260f92fd83:225d2136bce5c23c456da01ca9b07a3db1602f71275c421b28269935ed2733d0": "9e55c18e6e6a2c98a2b2e2e69aa32930cb25cbbdf0e053fd63bfce367bc28faf",
    "src/probity_records/ai_passport_responder.py:_QUERY:2b9fe0154cf9c5801c7aa539e879b79e84c0c2566b9009e2744897209d4e82f1:8b7674faf44348ca457004d96980679d91ecf4ec57e29c8bd876af307a7f8702": "55dcc9cf8dbaf62b1ddb9840f94271bbc7f2fe876846babdfc57b9e1b74065c2",
    "src/probity_records/ai_passport_responder.py:parameters:8551e3635451394df183cca370a070a17da71f3df3b70d405b0cb480e2e0311b:5ba7267a21c59873947335a1a1ff995f360755e8b55d77b256679c38c6ecee05": "f0df5cce503e7fb313a8fe2501923a9c60a7cc2e860db27b87fbccbfba0c9cd5",
    "src/probity_records/ai_passport_responder.py:_own:3210a259a952f7f4d331c12c221b0ed4027e1647299f6eab47023b9f9f922482:506a16b7de846ca959311d8d1011b3eb920a6be9bccba0ff3a2370dc6568ee0c": "927fe223a19ee1b026fea917ba722bdeb5dcab10a67bed8905718b4bf9876269",
    "src/probity_records/ai_passport_responder.py:_state:3551e750bc8f9bb15b0bb68a9121f36633e8406ea2374f2c2bdfe8c95ea0c573:0174aa337f33bb3636d9f479abb332ff77e097b77d2dfd8204009e8af8e31751": "b6638806c98022509b6e80a8f46639cfa89bcbf25c20b3c52d23e2696e47520b",
}


#: The digest (``_digest`` of the parsed module, so a docstring edit does not move it) of the witness module a reviewer has read.
#: A witness that passes by its meaning (``len == len``, a helper that returns a constant) is no shape the static read can
#: refuse, so any other edit of a reviewed witness is a diff here that a reviewer re-pins. Regenerate it with
#: ``uv run python -c "import runpy; print(runpy.run_path('scripts/mutate_ai_passport.py')['witness_digest']('.'))"``.
REVIEWED_WITNESSES: str = "fad3370d60e84a6ba5e32a3bae36bf96ffbe8498f4e643ea794d946346f839b0"


def witness_digest(root: Path) -> str | None:
    """The digest of the witness module under ``root`` as ``REVIEWED_WITNESSES`` pins it, or None when it cannot be read."""
    try:
        tree = ast.parse((root / WITNESSES).read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    return _digest(tree)


def entry_digest(entry: dict[str, Any]) -> str:
    """The sha256 of one registry entry as read (every field, keys sorted, ASCII JSON): what ``REVIEWED`` pins. It is
    read from the parsed table, so a TOML respelling of the same values (a literal string, an escape, CRLF) pins the same."""
    text = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def ast_fields() -> dict[str, tuple[str, ...]]:
    """The field names of every node class of the running interpreter's ``_ast``: the generator of ``FIELDS_312``."""
    import _ast
    return {name: cls._fields for name, cls in sorted(vars(_ast).items()) if isinstance(cls, type) and issubclass(cls, ast.AST)}


#: ``ast_fields()`` on CPython 3.12.14, the package's floor: the grammar a canonical text is written in. A test regenerates
#: it on every 3.12 interpreter and must find it unchanged.
FIELDS_312: dict[str, tuple[str, ...]] = {
    'AST': (), 'Add': (), 'And': (), 'AnnAssign': ('target', 'annotation', 'value', 'simple'), 'Assert': ('test', 'msg'),
    'Assign': ('targets', 'value', 'type_comment'), 'AsyncFor': ('target', 'iter', 'body', 'orelse', 'type_comment'),
    'AsyncFunctionDef': ('name', 'args', 'body', 'decorator_list', 'returns', 'type_comment', 'type_params'),
    'AsyncWith': ('items', 'body', 'type_comment'), 'Attribute': ('value', 'attr', 'ctx'),
    'AugAssign': ('target', 'op', 'value'), 'Await': ('value',), 'BinOp': ('left', 'op', 'right'), 'BitAnd': (),
    'BitOr': (), 'BitXor': (), 'BoolOp': ('op', 'values'), 'Break': (), 'Call': ('func', 'args', 'keywords'),
    'ClassDef': ('name', 'bases', 'keywords', 'body', 'decorator_list', 'type_params'),
    'Compare': ('left', 'ops', 'comparators'), 'Constant': ('value', 'kind'), 'Continue': (), 'Del': (),
    'Delete': ('targets',), 'Dict': ('keys', 'values'), 'DictComp': ('key', 'value', 'generators'), 'Div': (), 'Eq': (),
    'ExceptHandler': ('type', 'name', 'body'), 'Expr': ('value',), 'Expression': ('body',), 'FloorDiv': (),
    'For': ('target', 'iter', 'body', 'orelse', 'type_comment'), 'FormattedValue': ('value', 'conversion', 'format_spec'),
    'FunctionDef': ('name', 'args', 'body', 'decorator_list', 'returns', 'type_comment', 'type_params'),
    'FunctionType': ('argtypes', 'returns'), 'GeneratorExp': ('elt', 'generators'), 'Global': ('names',), 'Gt': (),
    'GtE': (), 'If': ('test', 'body', 'orelse'), 'IfExp': ('test', 'body', 'orelse'), 'Import': ('names',),
    'ImportFrom': ('module', 'names', 'level'), 'In': (), 'Interactive': ('body',), 'Invert': (), 'Is': (), 'IsNot': (),
    'JoinedStr': ('values',), 'LShift': (), 'Lambda': ('args', 'body'), 'List': ('elts', 'ctx'),
    'ListComp': ('elt', 'generators'), 'Load': (), 'Lt': (), 'LtE': (), 'MatMult': (), 'Match': ('subject', 'cases'),
    'MatchAs': ('pattern', 'name'), 'MatchClass': ('cls', 'patterns', 'kwd_attrs', 'kwd_patterns'),
    'MatchMapping': ('keys', 'patterns', 'rest'), 'MatchOr': ('patterns',), 'MatchSequence': ('patterns',),
    'MatchSingleton': ('value',), 'MatchStar': ('name',), 'MatchValue': ('value',), 'Mod': (),
    'Module': ('body', 'type_ignores'), 'Mult': (), 'Name': ('id', 'ctx'), 'NamedExpr': ('target', 'value'),
    'Nonlocal': ('names',), 'Not': (), 'NotEq': (), 'NotIn': (), 'Or': (), 'ParamSpec': ('name',), 'Pass': (), 'Pow': (),
    'RShift': (), 'Raise': ('exc', 'cause'), 'Return': ('value',), 'Set': ('elts',), 'SetComp': ('elt', 'generators'),
    'Slice': ('lower', 'upper', 'step'), 'Starred': ('value', 'ctx'), 'Store': (), 'Sub': (),
    'Subscript': ('value', 'slice', 'ctx'), 'Try': ('body', 'handlers', 'orelse', 'finalbody'),
    'TryStar': ('body', 'handlers', 'orelse', 'finalbody'), 'Tuple': ('elts', 'ctx'),
    'TypeAlias': ('name', 'type_params', 'value'), 'TypeIgnore': ('lineno', 'tag'), 'TypeVar': ('name', 'bound'),
    'TypeVarTuple': ('name',), 'UAdd': (), 'USub': (), 'UnaryOp': ('op', 'operand'), 'While': ('test', 'body', 'orelse'),
    'With': ('items', 'body', 'type_comment'), 'Yield': ('value',), 'YieldFrom': ('value',), 'alias': ('name', 'asname'),
    'arg': ('arg', 'annotation', 'type_comment'),
    'arguments': ('posonlyargs', 'args', 'vararg', 'kwonlyargs', 'kw_defaults', 'kwarg', 'defaults'), 'boolop': (),
    'cmpop': (), 'comprehension': ('target', 'iter', 'ifs', 'is_async'), 'excepthandler': (), 'expr': (),
    'expr_context': (), 'keyword': ('arg', 'value'), 'match_case': ('pattern', 'guard', 'body'), 'mod': (), 'operator': (),
    'pattern': (), 'stmt': (), 'type_ignore': (), 'type_param': (), 'unaryop': (),
    'withitem': ('context_expr', 'optional_vars'),
}


def _canon(node: ast.AST) -> str:
    """``node`` as text that no layout, comment or interpreter version changes. ``ast.dump`` is not that: Python 3.13
    leaves out the empty and ``None`` fields that 3.12 prints, so one tree has two dumps. Here a node is its class name and
    its fields in order, with ``None`` and empty lists left out (a constant is the one node that keeps its ``None``).

    Two more rules keep one tree one text on every interpreter the package allows. An empty string constant among the
    values of an f-string is left out: 3.12.3 and 3.12.4 end the format spec ``>{b}`` with one and later 3.12 releases do
    not, and it adds nothing to the string. A field that the node's class lacks in the 3.12 grammar (``FIELDS_312``) is
    left out while it holds the default of its type (``None``, an empty list, ``False``, ``0`` or ``""``): 3.15 adds
    ``is_lazy=0`` to every import. Holding any other value it is kept, since it then says what 3.12 cannot (``lazy
    import``), so the text and every digest over it move. A class that 3.12 lacks keeps every field."""
    def fields(node: ast.AST) -> list[tuple[str, object]]:
        grammar = FIELDS_312.get(type(node).__name__)
        out = []
        for name, item in ast.iter_fields(node):
            if isinstance(node, ast.JoinedStr) and name == "values" and isinstance(item, list):
                item = [part for part in item
                        if not (isinstance(part, ast.Constant) and type(part.value) is str and not part.value)]
            if name in ("kind", "type_comment") or item is None or (isinstance(item, list) and not item):
                continue
            if grammar is not None and name not in grammar and type(item) in (bool, int, str) and not item:
                continue
            out.append((name, item))
        return out

    def walk(value: object) -> object:
        if isinstance(value, ast.Constant):
            return ["Constant", type(value.value).__name__, repr(value.value)]
        if isinstance(value, ast.AST):
            return [type(value).__name__, *([name, walk(item)] for name, item in fields(value))]
        if isinstance(value, list):
            return [walk(item) for item in value]
        return repr(value)
    return json.dumps(walk(node), separators=(",", ":"))


def _digest(node: ast.AST) -> str:
    """The digest of ``node`` without the docstring of itself or of any def or class inside it: a docstring edit is no
    change of what the code does."""
    tree = copy.deepcopy(node)
    for sub in ast.walk(tree):
        if isinstance(sub, (ast.Module, *_DEFS)) and sub.body:
            first = sub.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                sub.body = sub.body[1:]
    return hashlib.sha256(_canon(tree).encode("utf-8")).hexdigest()


def _cover(tree: ast.Module, text: str, lo: int, hi: int) -> tuple[ast.AST, list[str], ast.AST]:
    """The innermost statement of ``tree`` whose source holds characters ``lo`` to ``hi`` of ``text`` (the module when no
    statement does), the names of the defs and classes around it, and the top-level statement that holds it."""
    raw = text.encode("utf-8")
    first, last = len(text[:lo].encode("utf-8")), len(text[:hi].encode("utf-8"))
    starts = [0]
    for line in raw.split(b"\n"):  # the tree's columns are bytes of UTF-8
        starts.append(starts[-1] + len(line) + 1)
    best: tuple[ast.AST, list[str], ast.AST] = (tree, [], tree)
    width = len(raw) + 1

    def visit(node: ast.AST, names: list[str], top: ast.AST) -> None:
        nonlocal best, width
        for child in ast.iter_child_nodes(node):
            inner, held = names, top
            if isinstance(child, ast.stmt):
                a, b = starts[child.lineno - 1] + child.col_offset, starts[(child.end_lineno or child.lineno) - 1] + (child.end_col_offset or 0)
                if not (a <= first and last <= b):
                    continue
                held = child if node is tree else top
                if b - a < width:
                    best, width = (child, names, held), b - a
                if isinstance(child, _DEFS):
                    inner = [*names, child.name]
            visit(child, inner, held)

    visit(tree, [], tree)
    return best


def _scope(node: ast.AST, names: list[str]) -> str:
    """The dotted names around a statement (its own too when it is a def or class), or the name a top-level assignment
    binds, or ``<module>``."""
    if isinstance(node, _DEFS):
        names = [*names, node.name]
    elif not names and isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        names = [node.target.id]
    elif not names and isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        names = [node.targets[0].id]
    return ".".join(names) or "<module>"


@functools.lru_cache(maxsize=16)
def _parsed(text: str) -> ast.Module:
    return ast.parse(text)


def identity(text: str, old: str, new: str) -> tuple[str, str, str, str]:
    """(scope, before, after, holder) of the mutant that replaces the one ``old`` in ``text`` by ``new``: where the
    mutation is, the digest of the statement that holds it before and after, and the digest of the top-level statement
    that holds it. A replacement that does not parse has the digest of its whole text, so two of them never meet."""
    lo = text.index(old)
    node, names, top = _cover(_parsed(text), text, lo, lo + len(old))
    mutated = text[:lo] + new + text[lo + len(old):]
    try:
        tree = ast.parse(mutated)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        after = hashlib.sha256(("invalid " + mutated).encode("utf-8", "surrogatepass")).hexdigest()
    else:
        after = _digest(_cover(tree, mutated, lo, lo + len(new))[0])
    return _scope(node, names), _digest(node), after, _digest(top)


def identities(root: Path) -> list[tuple[str, str, str, str, str]]:
    """(path, scope, before, after, holder) of every mutant, in order; each target is in its module exactly once."""
    texts: dict[Path, str] = {}
    found: list[tuple[str, str, str, str, str]] = []
    for path, old, new in MUTANTS:
        text = texts.setdefault(path, (root / path).read_text(encoding="utf-8"))
        found.append((path.as_posix(), *identity(text, old, new)))
    return found


def identity_problems(ids: list[tuple[str, str, str, str, str]]) -> list[str]:
    """``NOOP_MUTANT`` for a mutant whose statement reads the same after as before, and ``DUPLICATE_MUTANT`` for two
    mutants of one identity (an entry could not tell them apart)."""
    lines: list[str] = []
    seen: dict[tuple[str, str, str, str], int] = {}
    for number, (path, scope, before, after, _) in enumerate(ids, 1):
        if before == after:
            lines.append(f"NOOP_MUTANT {number:03d}")
        key = (path, scope, before, after)
        if key in seen:
            lines.append(f"DUPLICATE_MUTANT {number:03d} {seen[key]:03d}")
        seen.setdefault(key, number)
    return lines


# ---- what the registry's facts are read from: every module parsed once, and every name bound or reached ---------------------
#
# A call-site set and a premise digest are facts about names, and Python can reach a name without spelling it. These checks
# hold only while no module they read reaches a name by a string it computes, so the scan refuses every such form it knows,
# a closed list: a call of getattr, setattr, delattr or hasattr (or their dunder methods) whose name is not a constant
# string (or a dunder name given to setattr or delattr), and any of them passed as a value; globals(), vars(), locals(); the
# namespaces __dict__, __globals__, f_globals, f_locals and __builtins__; an attribute named modules or sys on any
# expression (sys.modules by every road: os.sys, importlib.sys, (sys,)[0]); a store into any dunder attribute
# (f.__code__ = ..., which changes a function while its def stays byte for byte); eval, exec, compile, __import__,
# breakpoint; importlib's import_module and module_from_spec, operator's attrgetter and methodcaller, inspect's
# getmembers, pkgutil's resolve_name, gc's object walks, pickle's find_class, unittest.mock and its patch; the resolvers
# that turn a string into an object or run it as code, by module (_pickle, annotationlib, bdb, cProfile, doctest,
# importlib.metadata, logging.config, multiprocessing, pdb, profile, pydoc, rlcompleter, string, timeit, trace, unittest,
# xmlrpc) and by name (string.Formatter's get_field, vformat and format_field, pydoc's resolve through the module alone,
# logging's dictConfig, unittest's loadTestsFromName, xmlrpc's resolve_dotted_attribute, importlib.metadata's
# EntryPoint, typing's get_type_hints, inspect's get_annotations, ForwardRef, doctest's run_docstring_examples, the
# pickle readers ForkingPickler and Unpickler); the annotation store (__annotations__ and __annotate__, whose strings
# typing and inspect evaluate); an import of builtins, __main__, code, codeop, copyreg, ctypes, gc, importlib.util,
# marshal, mock, pickle, pkgutil, runpy, shelve or any module above; and a star import. The bare name ``resolve`` is NOT
# on the list: Path.resolve is read by clock_lint and clock_tripwire (one use at module level, which no digest pins), and
# pydoc.resolve is closed by refusing the module pydoc and the attribute pydoc. A form of the list in a def that a reviewer has read and pinned by its digest
# (``DYNAMIC_REVIEWED``) is allowed while the def is unchanged. A way to reach a name that is outside this list (reading
# process memory, say) is not seen: that is the residual of a static read, and the list grows with each one found.

_ATTRIBUTE_CALLS = frozenset({"getattr", "setattr", "delattr", "hasattr", "__getattribute__", "__getattr__", "__setattr__",
                              "__delattr__"})
_NAMESPACE_CALLS = frozenset({"globals", "vars", "locals"})
#: The annotation store: a string kept in it is evaluated by typing.get_type_hints and inspect.get_annotations, so a store
#: of a computed string into it reaches a name. Refused as an attribute (``f.__annotations__``) and as a name.
_ANNOTATION_ATTRS = frozenset({"__annotations__", "__annotate__"})
_NAMESPACE_ATTRS = frozenset({"__dict__", "__globals__", "f_globals", "f_locals", "__builtins__"}) | _ANNOTATION_ATTRS
_REFUSED_NAMES = frozenset({"eval", "exec", "compile", "__import__", "breakpoint", "__builtins__"}) | _ANNOTATION_ATTRS
#: Names that resolve a string to an object (or run it) through a module the scan allows or through an object: a Formatter
#: subclass, a module that imported pydoc, typing, inspect. Refused as a name, as an attribute of any expression and as a
#: from-imported name.
_RESOLVER_NAMES = frozenset({"Formatter", "get_field", "vformat", "format_field", "resolve_dotted_attribute", "dictConfig",
                             "fileConfig", "loadTestsFromName", "loadTestsFromNames", "EntryPoint", "entry_points",
                             "get_type_hints", "get_annotations", "ForwardRef", "evaluate_forward_ref",
                             "call_annotate_function", "run_docstring_examples", "ForkingPickler", "Unpickler", "pydoc"})
_REFUSED_ANYWHERE = frozenset({"import_module", "module_from_spec", "attrgetter", "methodcaller", "getmembers",
                               "getmembers_static", "getattr_static", "resolve_name", "locate", "get_objects",
                               "get_referrers", "get_referents", "find_class", "__import__", "patch", "monkeypatch"}) | _RESOLVER_NAMES
#: The import table of the interpreter (``sys.modules``) and the ``sys`` module itself, reached from any expression: the
#: object before the dot is often a module that imported sys (``os.sys``, ``importlib.sys``) or sys in another shape
#: (``(sys,)[0]``), so the attribute name is what the scan refuses.
_REFUSED_ATTRS = frozenset({"modules", "sys"})
#: A constant name a getattr-like call may not read: it would hand over a namespace or a refused form by another road.
_UNREADABLE = (_NAMESPACE_ATTRS | _NAMESPACE_CALLS | _ATTRIBUTE_CALLS | _REFUSED_NAMES | _REFUSED_ANYWHERE
               | _REFUSED_ATTRS)
#: The calls that store or delete an attribute by name: a constant dunder name is a store into the object's machinery.
_STORE_CALLS = frozenset({"setattr", "delattr", "__setattr__", "__delattr__"})
#: Modules that resolve a dotted or computed string to an object, or run a string as code: the pickle readers (a GLOBAL
#: opcode names a module and an attribute in bytes), string.Formatter, pydoc, logging.config (the factory named by ``()``),
#: unittest (a loader calls what it resolves, and every unittest.X, mock included, by prefix), xmlrpc.server, the entry
#: points of importlib.metadata, annotationlib (3.14), and doctest, timeit, cProfile, profile, trace, pdb and bdb (each runs a
#: string), rlcompleter (getattr by a typed name). Refused by the text, so a module this interpreter lacks is refused too.
_RESOLVER_MODULES = frozenset({"_pickle", "annotationlib", "bdb", "cProfile", "doctest", "importlib.metadata", "logging.config",
                               "multiprocessing", "pdb", "profile", "pydoc", "rlcompleter", "string", "timeit", "trace",
                               "unittest", "xmlrpc"})
_REFUSED_MODULES = frozenset({"__main__", "builtins", "code", "codeop", "copyreg", "ctypes", "gc", "importlib.util", "marshal",
                              "mock", "pickle", "pkgutil", "runpy", "shelve"}) | _RESOLVER_MODULES
#: The defs that use a form of the list above, each read by a reviewer and pinned by its digest: none of them can reach a
#: registered helper or rebind a premise. A change of one of these defs refuses the run until it is read again.
#: canonical_identity reads the fields of its own frozen dataclass by name; clock_tripwire swaps the clock readers of the
#: standard library's own modules (time, datetime, uuid, asyncio, threading), reads frames' module names and compares a
#: frame's globals by identity with the logging module's (_StampChain.holds), which _StampChain.capture imports by that
#: one constant name and only reads; clock_lint's AST visitor keeps a dict of its own named ``modules`` (an import alias
#: of the scanned text to a module name), which is never the interpreter's sys.modules.
DYNAMIC_REVIEWED: dict[str, str] = {
    "src/probity_records/canonical_identity.py:CanonicalIdentity._value": "930a44db7baab23ce057bece3dcf562cfb30b2f1e6c07fde56f9d33a727e3e93",
    "src/probity_records/canonical_identity.py:Ref.__post_init__": "22a2b4372853604cc331a3ac1d8067fc3db5e61dd3d13275fed995de5a6d670a",
    "src/probity_records/clock_lint.py:_Visitor.__init__": "2d5e4bfea4c5a54c8feed55a53a69d349c17d057a489e37d3886e45900348fbe",
    "src/probity_records/clock_lint.py:_Visitor._resolve": "c7e2dbbdf1826c944627f66c2d67eb25b97366ca7d45261b2d0dac44a8f85c32",
    "src/probity_records/clock_lint.py:_Visitor.visit_Import": "3c0f7d0302ff94473a6a30a1c27da1a03dd3db60d7764c531a3baa412b8871a7",
    "src/probity_records/clock_tripwire.py:Tripwire._attribute": "ea4b228e6ded86a74ae22a0a19d02820201a873d02bc3b1aa6f29f532c3e7c72",
    "src/probity_records/clock_tripwire.py:Tripwire._release": "d9303711a479f589caa9a28c0a832bd57ac33e78febd2d1e4ae250ba4056205a",
    "src/probity_records/clock_tripwire.py:Tripwire._wrap": "3de881058882c197ad0b1b232131608013c7390ef58fd071b8a10b211b51ad8c",
    "src/probity_records/clock_tripwire.py:Tripwire.install": "b3bddc2ac6f02e4190b05e6202690e2a61abec2102fd6968b52a84d5c6b32593",
    "src/probity_records/clock_tripwire.py:_StampChain.capture": "ea60308af4aabe5eb3b33518967d76f53c93680954a8e6908d339be1cef90724",
    "src/probity_records/clock_tripwire.py:_StampChain.holds": "f630952a53a2155585bb08318a27755090ed454e8b44091f7792fdc5611f2981",
    "src/probity_records/clock_tripwire.py:_forbidden_name": "ff03123d34c28aaf384c492d1823fd90760697c0f38788ebcaef89a7aad37f4e",
}


def _refused_module(name: str) -> bool:
    return any(name == refused or name.startswith(refused + ".") for refused in _REFUSED_MODULES)


def _dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


def _constant_name(call: ast.Call, func: str) -> bool:
    """Whether the name a getattr-like call ``func`` reads is a constant string that names no namespace or refused form:
    the second argument of ``getattr(obj, name)`` and of ``object.__setattr__(obj, name, value)``, the first of
    ``obj.__getattribute__(name)``. ``getattr(m, "__dict__")`` and ``getattr(sys, "modules")`` are the refused forms, and
    so is a dunder name given to a call that stores or deletes (``setattr(f, "__code__", other)``)."""
    if not call.args:
        return False
    named = call.args[1] if len(call.args) >= 2 else call.args[0]
    return (isinstance(named, ast.Constant) and isinstance(named.value, str) and named.value not in _UNREADABLE
            and not (func in _STORE_CALLS and _dunder(named.value)))


def _owner(node: ast.AST, parents: dict[ast.AST, ast.AST]) -> tuple[str, ast.AST | None]:
    """The dotted qualname of the defs around ``node`` and the innermost one (None at module level)."""
    names: list[str] = []
    inner: ast.AST | None = None
    up = parents.get(node)
    while up is not None:
        if isinstance(up, _DEFS):
            names.append(up.name)
            inner = inner or up
        up = parents.get(up)
    return ".".join(reversed(names)) or "<module>", inner


def _sites(rel: str, tree: ast.Module) -> list[str]:
    """Every place in ``tree`` that reaches a name by a string it computes or through a namespace (the list above), as
    ``path:qualname form``, less those in a def that ``DYNAMIC_REVIEWED`` pins at its current digest."""
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    found: list[str] = []

    def site(node: ast.AST, form: str) -> None:
        qualname, inner = _owner(node, parents)
        key = f"{rel}:{qualname}"
        if inner is not None and DYNAMIC_REVIEWED.get(key) == _digest(inner):
            return
        found.append(f"{key} {form}")

    for node in ast.walk(tree):
        up = parents.get(node)
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _refused_module(alias.name):
                    site(node, f"imports {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    site(node, f"imports every name of {module or '.'}")
                elif (node.level == 0 and (_refused_module(module) or _refused_module(f"{module}.{alias.name}"))) or (
                        alias.name in _REFUSED_NAMES | _REFUSED_ANYWHERE | _NAMESPACE_CALLS | _ATTRIBUTE_CALLS | _REFUSED_ATTRS):
                    site(node, f"imports {alias.name} from {module or '.'}")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            called = isinstance(up, ast.Call) and up.func is node
            if node.id in _REFUSED_NAMES or node.id in _REFUSED_ANYWHERE or node.id in _NAMESPACE_CALLS:
                site(node, f"uses {node.id}")
            elif node.id in _ATTRIBUTE_CALLS and not (called and isinstance(up, ast.Call) and _constant_name(up, node.id)):
                site(node, f"uses {node.id} with a computed name" if called else f"passes {node.id} as a value")
        elif isinstance(node, ast.Attribute):
            called = isinstance(up, ast.Call) and up.func is node
            if node.attr in _REFUSED_ANYWHERE or node.attr in _NAMESPACE_ATTRS or node.attr in _REFUSED_ATTRS:
                site(node, f"uses .{node.attr}")
            elif _dunder(node.attr) and not isinstance(node.ctx, ast.Load):  # f.__code__ = ..., del f.__defaults__
                site(node, f"stores into .{node.attr}")
            elif node.attr in _ATTRIBUTE_CALLS and not (called and isinstance(up, ast.Call) and _constant_name(up, node.attr)):
                site(node, f"uses .{node.attr} with a computed name" if called else f"passes .{node.attr} as a value")
    return found


_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def _bound(body: list[ast.stmt], name: str) -> int:
    """How many times the statements ``body`` bind ``name`` in their own namespace (a module's, a class's or a function's):
    each def or class, assignment, augmented or annotated target, import (a star import counts), loop or ``with`` target,
    exception name, match capture, deletion and walrus, in any branch at any depth."""
    count = 0
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, _DEFS):
            count += node.name == name
            stack.extend(node.decorator_list)
            if isinstance(node, ast.ClassDef):
                stack.extend([*node.bases, *(keyword.value for keyword in node.keywords)])
            else:
                stack.extend(d for d in (*node.args.defaults, *node.args.kw_defaults) if d is not None)
            continue  # the body is a namespace of its own
        if isinstance(node, ast.Lambda):
            stack.extend(d for d in (*node.args.defaults, *node.args.kw_defaults) if d is not None)
            continue
        if isinstance(node, _COMPREHENSIONS):  # its targets are its own; a walrus in it binds here
            count += sum(isinstance(sub, ast.NamedExpr) and sub.target.id == name for sub in ast.walk(node))
            continue
        if isinstance(node, ast.Name):
            count += node.id == name and not isinstance(node.ctx, ast.Load)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            count += sum(alias.name == "*" or (alias.asname or alias.name.split(".")[0]) == name for alias in node.names)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            count += node.name == name
        elif isinstance(node, ast.MatchMapping):
            count += node.rest == name
        stack.extend(ast.iter_child_nodes(node))
    return count


def _simple(statement: ast.stmt, name: str) -> bool:
    """Whether ``statement`` binds ``name`` unconditionally and alone: a def or class of that name, or an assignment (with
    a value) to that one name."""
    if isinstance(statement, _DEFS):
        return statement.name == name
    if isinstance(statement, ast.Assign):
        return len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name) and statement.targets[0].id == name
    return (isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name) and statement.target.id == name
            and statement.value is not None)


def _written_attribute(node: ast.AST) -> str | None:
    """The attribute a store, delete or explicit attribute call writes, if statically named."""
    if isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load):
        return node.attr
    if not isinstance(node, ast.Call) or not isinstance(node.func, (ast.Name, ast.Attribute)) or len(node.args) < 2:
        return None
    func = node.func.id if isinstance(node.func, ast.Name) else node.func.attr
    if func not in ("setattr", "delattr", "__setattr__", "__delattr__"):
        return None
    key = node.args[1]
    return key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None


@dataclass
class _Stores:
    """Count rebindings once per parsed tree. Each scan owns its counts, including trees read later."""

    attributes: Counter[str] = field(default_factory=Counter)
    globals: Counter[str] = field(default_factory=Counter)

    def add(self, tree: ast.Module) -> None:
        """Count a global name once per declaration, even if it appears twice in that statement."""
        for node in ast.walk(tree):
            if isinstance(node, ast.Global):
                self.globals.update(set(node.names))
            elif (name := _written_attribute(node)) is not None:
                self.attributes[name] += 1

    def count(self, name: str, *, module_level: bool) -> int:
        """Attribute writes apply at any depth. A global declaration refers only to the module."""
        return self.attributes[name] + (self.globals[name] if module_level else 0)


def _statement(tree: ast.Module, scope: str, stores: _Stores) -> tuple[ast.AST | None, str | None]:
    """The one statement ``scope`` names (dotted for a method or a nested def) and None, or None and why there is no one.

    Python runs the last binding of a name, so a digest of the first one says nothing once there is another: each part of
    the scope must be bound exactly once in its namespace, by an unconditional def, class or single-name assignment, and by
    nothing else anywhere the scan reads (``stores`` counts writes across those modules). A name bound twice, in a
    branch, by an import, through ``global`` or from outside is not statically digestible."""
    body: list[ast.stmt] = tree.body
    node: ast.AST | None = None
    for depth, part in enumerate(scope.split(".")):
        simple = [s for s in body if _simple(s, part)]
        if not simple:
            return None, f"{scope}: {part} is not a def, class or assignment of its namespace"
        count = _bound(body, part) + stores.count(part, module_level=depth == 0)
        if count != 1 or len(simple) != 1:
            return None, f"{scope}: {part} is bound {count} times, not once by one unconditional statement"
        node = simple[0]
        body = node.body if isinstance(node, _DEFS) else []
    return node, None


class _Scan:
    """The modules the registry's facts are read from, each parsed once, and what could not be read. A file that does not
    exist is no problem here (a premise whose file is gone is drift); one that cannot be read, decoded or parsed is."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.problems: list[str] = []
        self._trees: dict[str, ast.Module | None] = {}
        self._stores = _Stores()

    def tree(self, rel: str) -> ast.Module | None:
        if rel not in self._trees:
            self._trees[rel] = None
            try:
                tree = ast.parse((self.root / rel).read_text(encoding="utf-8"), filename=rel)
            except FileNotFoundError:
                pass
            except (OSError, ValueError, SyntaxError, RecursionError, MemoryError) as err:
                self.problems.append(f"{rel}: {type(err).__name__}: {' '.join(str(err).split())[:200]}")
            else:
                self._stores.add(tree)
                self._trees[rel] = tree
        return self._trees[rel]

    def sources(self) -> dict[str, ast.Module]:
        """Every module under ``SOURCES`` by its dotted name (``<package>`` for the package's own ``__init__``)."""
        base = self.root / SOURCES
        found: dict[str, ast.Module] = {}
        for path in sorted(base.rglob("*.py")):
            parts = path.relative_to(base).with_suffix("").parts
            tree = self.tree(path.relative_to(self.root).as_posix())
            if tree is not None:
                found[".".join(parts[:-1] if parts[-1] == "__init__" else parts) or "<package>"] = tree
        return found

    def premise(self, path: str, scope: str) -> tuple[str | None, str | None]:
        """The digest of the statement ``scope`` of ``path`` and None, or None and why it has none."""
        tree = self.tree(path)
        if tree is None:
            return None, f"{path} cannot be read"
        node, why = _statement(tree, scope, self._stores)
        return (None, why) if node is None else (_digest(node), None)

    def sites(self) -> list[str]:
        return [line for rel, tree in sorted(self._trees.items()) if tree is not None for line in _sites(rel, tree)]


def _callers(modules: dict[str, ast.Module], helper: str) -> list[str]:
    found: set[str] = set()
    for module, tree in modules.items():
        aliases = {helper}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                aliases.update(a.asname or a.name for a in node.names if a.name == helper)
        found.update(_references(tree, module, helper, aliases, []))
    return sorted(found)


def callers(root: Path, helper: str) -> list[str]:
    """Every place under ``SOURCES`` that names ``helper``, as ``module:qualname`` (``<module>`` outside any def): a name
    that is read, an attribute of that name, an import of it (and then each read of the name it is imported as), and a
    string that names it (``getattr``, ``__all__``, ``'pkg.mod.helper'``) and a class-pattern keyword. A new caller anywhere
    is a new element. A name reached in any
    other way is a computed-name site, which ``check_registry`` refuses."""
    scan = _Scan(root)
    modules = scan.sources()
    if scan.problems:
        raise ValueError(scan.problems[0])
    return _callers(modules, helper)


def _names_helper(text: str, helper: str) -> bool:
    """Whether the whole string ``text`` names ``helper``: the bare name, or a dotted or colon path that ends in it
    (``pkg.mod.helper``, ``pkg.mod:helper``), the shape every resolver takes. Prose that mentions the helper among other
    words is no reference."""
    return re.fullmatch(rf"(?:{_IDENT}[.:])*{re.escape(helper)}", text) is not None


def _references(node: ast.AST, module: str, helper: str, aliases: set[str], names: list[str]) -> set[str]:
    """Every def (``<module>`` outside any) under ``node`` that reads ``helper``: a name, an attribute, an import, a string
    that names it (``_names_helper``) and a class-pattern keyword (``case object(helper=h)``, whose ``kwd_attrs`` hold the
    plain string and no Constant node)."""
    found: set[str] = set()
    for child in ast.iter_child_nodes(node):
        if ((isinstance(child, ast.Name) and child.id in aliases) or (isinstance(child, ast.Attribute) and child.attr == helper)
                or (isinstance(child, ast.Constant) and isinstance(child.value, str) and _names_helper(child.value, helper))
                or (isinstance(child, ast.MatchClass) and helper in child.kwd_attrs)
                or (isinstance(child, ast.ImportFrom) and any(a.name == helper for a in child.names))):  # fmt: skip
            found.add(f"{module}:{'.'.join(names) or '<module>'}")
        found |= _references(child, module, helper, aliases, [*names, child.name] if isinstance(child, _DEFS) else names)
    return found


def premise_digest(root: Path, path: str, scope: str) -> str | None:
    """The digest of the statement ``scope`` of module ``path``, or None when the file or the one statement is not there."""
    return _Scan(root).premise(path, scope)[0]


def _is(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _entry_problem(entry: object) -> str | None:
    """Why one entry of the registry is outside its grammar, or None. Every field is required but ``callsites``, which the
    class ``caller-precondition`` requires and no other class may carry; every string has one spelling; no list repeats."""
    if not isinstance(entry, dict):
        return "an entry is not a table"
    unknown = sorted(set(entry) - _KEYS)
    if unknown:
        return f"unknown key {unknown[0]!r}"
    missing = sorted(_KEYS - {"callsites"} - set(entry))
    if missing:
        return f"missing key {missing[0]!r}"
    for column, pattern in (("path", _PATH), ("scope", _SCOPE), ("reason", _PROSE), ("witness", _NAME), ("before", _HEX),
                            ("after", _HEX), ("holder", _HEX)):
        if not _is(entry[column], pattern):
            return f"{column} {entry[column]!r} is outside the registry's grammar"
    if entry["class"] not in CLASSES:
        return f"class is none of {', '.join(CLASSES)}"
    if not isinstance(entry["premises"], list):
        return "premises is not an array"
    seen: set[tuple[str, ...]] = set()
    for premise in entry["premises"]:
        if not isinstance(premise, dict):
            return "a premise is not a table"
        shape = set(premise)
        if shape == {"path", "scope", "digest"}:
            if not (_is(premise["path"], _PATH) and _is(premise["scope"], _NAME) and _is(premise["digest"], _HEX)):
                return "a premise has a path, a scope or a digest outside the registry's grammar"
            premise_id: tuple[str, ...] = ("code", premise["path"], premise["scope"])
        elif shape == {"dist", "version"}:
            if not (_is(premise["dist"], _DIST) and _is(premise["version"], _VERSION)):
                return "a premise has a distribution or a version outside the registry's grammar"
            premise_id = ("dist", re.sub(r"[-_.]+", "-", premise["dist"]).lower())
        else:
            return "a premise is neither {path, scope, digest} nor {dist, version}"
        if premise_id in seen:
            return f"the premise {':'.join(premise_id[1:])} is listed twice"
        seen.add(premise_id)
    sites = entry.get("callsites")
    if (entry["class"] == "caller-precondition") != ("callsites" in entry):
        return "callsites is required by the class caller-precondition and by no other"
    if sites is not None:
        if not isinstance(sites, dict) or not sites:
            return "callsites is not a table of helpers"
        for helper, where in sites.items():
            if not (_is(helper, _NAME) and isinstance(where, list) and where and all(_is(w, _SITE) for w in where)
                    and where == sorted(set(where))):  # fmt: skip
                return f"callsites of {helper!r} is not a sorted list of distinct module:qualname"
    return None


def _key(entry: dict[str, Any]) -> str:
    return f"{entry['path']}:{entry['scope']}:{entry['before']}:{entry['after']}"


def load_registry(root: Path) -> tuple[list[dict[str, Any]], str | None]:
    """The entries of ``REGISTRY`` and None, or no entry and why the file is not a registry. A missing or malformed file
    is never read as an empty one: an empty registry is ``equivalent = []``."""
    try:
        table = tomllib.loads((root / REGISTRY).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        return [], f"{REGISTRY}: {type(err).__name__}: {err}"
    entries = table.get("equivalent")
    if set(table) != {"equivalent"} or not isinstance(entries, list):
        return [], f"{REGISTRY} is not a table with one array 'equivalent'"
    for entry in entries:
        why = _entry_problem(entry)
        if why is not None:
            return [], why
    keys = [_key(e) for e in entries]
    if len(set(keys)) != len(keys):
        return [], "two entries share one identity"
    witnesses = [e["witness"] for e in entries]
    if len(set(witnesses)) != len(witnesses):
        twice = min(name for name in set(witnesses) if witnesses.count(name) > 1)
        return [], f"the witness {twice} is named by more than one entry: each entry has its own"
    return entries, None


# ---- the witnesses: a closed module, live functions, and a launcher whose proof is its own -------------------------------------


def _own(body: list[ast.stmt]) -> list[ast.AST]:
    """Every node of ``body`` that is not inside a nested def, class or lambda."""
    found: list[ast.AST] = []
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        found.append(node)
        if not isinstance(node, (*_DEFS, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(node))
    return found


#: The bound of a static read of an integer: every operand and result within 2**64 in absolute value, and a shift or power
#: exponent in 0..64, so no read allocates more than a few kilobytes and ``10 ** 10 ** 10`` is simply not read.
_FOLD_BOUND = 1 << 64


def _fold(node: ast.expr) -> int | None:
    """The value of an integer constant expression read without running it (int and bool constants, unary minus, ``+ - *
    << **``), or None when it cannot be read."""
    if isinstance(node, ast.Constant) and type(node.value) in (int, bool):
        value: int | None = int(node.value)
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _fold(node.operand)
        value = None if inner is None else -inner
    elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.LShift, ast.Pow)):
        left, right = _fold(node.left), _fold(node.right)
        if left is None or right is None or (isinstance(node.op, (ast.LShift, ast.Pow)) and not 0 <= right <= 64):
            return None
        value = (left + right if isinstance(node.op, ast.Add) else left - right if isinstance(node.op, ast.Sub)
                 else left * right if isinstance(node.op, ast.Mult) else left << right if isinstance(node.op, ast.LShift)
                 else left ** right)
    else:
        return None
    return value if value is not None and abs(value) <= _FOLD_BOUND else None


def _literal_size(node: ast.expr) -> str | None:
    """``nonempty`` or ``empty`` for a display (a list or tuple with no starred element) or a str or bytes constant, else None."""
    if isinstance(node, (ast.Tuple, ast.List)):
        return None if any(isinstance(e, ast.Starred) for e in node.elts) else "nonempty" if node.elts else "empty"
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return "nonempty" if node.value else "empty"
    return None


@dataclass(frozen=True)
class _Facts:
    """What a static read of one witness may lean on: the witness module's top level, and the names the witness binds."""

    literals: dict[str, ast.expr]  # top-level names bound once to a display or a str or bytes constant
    top: frozenset[str]  # every top-level name
    defs: frozenset[str]  # the defs of the witness module
    froms: frozenset[str]  # the names from-imported on WITNESS_FROM
    modules: frozenset[str]  # the standard-library modules imported
    bound: frozenset[str]  # every name bound anywhere inside this witness (a parameter, target, def, import, except name)
    nested: frozenset[str]  # the defs nested in this witness whose name is bound exactly once in it

    def builtin(self, name: str) -> bool:
        """Whether ``name`` is the builtin: nothing at the top level or in the witness binds it (``def range(n): return ()``
        would make every read of ``range`` false)."""
        return name not in self.top and name not in self.bound


def _facts(tree: ast.Module, fn: ast.FunctionDef | None = None) -> _Facts:
    literals: dict[str, ast.expr] = {}
    top: set[str] = set()
    defs: set[str] = set()
    froms: set[str] = set()
    modules: set[str] = set()
    for statement in tree.body:
        if isinstance(statement, ast.FunctionDef):
            defs.add(statement.name)
            top.add(statement.name)
        elif isinstance(statement, ast.Import):
            for alias in statement.names:
                modules.add(alias.asname or alias.name)
                top.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(statement, ast.ImportFrom):
            for alias in statement.names:
                top.add(alias.asname or alias.name)
                if statement.level == 0 and not alias.asname and f"{statement.module}.{alias.name}" in WITNESS_FROM:
                    froms.add(alias.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            names = [target.id for target in targets if isinstance(target, ast.Name)]
            for name in names:
                if name in top or len(targets) != 1 or statement.value is None or _literal_size(statement.value) is None:
                    literals.pop(name, None)
                elif name not in top:
                    literals[name] = statement.value
                top.add(name)
    counts: dict[str, int] = {}
    nested_defs: list[str] = []
    for node in ast.walk(fn) if fn is not None else ():
        names = []
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            names = [node.id]
        elif isinstance(node, ast.arg):
            names = [node.arg]
        elif isinstance(node, _DEFS) and node is not fn:
            names = [node.name]
            nested_defs.append(node.name)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            names = [node.name]
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [alias.asname or alias.name.split(".")[0] for alias in node.names]
        for name in names:
            counts[name] = counts.get(name, 0) + 1
    return _Facts(literals, frozenset(top), frozenset(defs), frozenset(froms), frozenset(modules), frozenset(counts),
                  frozenset(name for name in nested_defs if counts[name] == 1))


def _size(node: ast.expr, facts: _Facts) -> str | None:
    """``nonempty`` when iterating ``node`` yields at least once or raises, ``empty`` when it yields never, else None (the
    read is one-way: whatever it cannot read is neither). Read by rule: (a) a list or tuple display, (b) a str or bytes
    constant, (c) a top-level name bound once to one of those, (d) range of folded integer constants, (e) itertools.product
    of iterables read the same way."""
    literal = _literal_size(node)
    if literal is not None:
        return literal
    if isinstance(node, ast.Name):
        value = facts.literals.get(node.id)
        return None if value is None or node.id in facts.bound else _literal_size(value)
    if not isinstance(node, ast.Call):
        return None
    if isinstance(node.func, ast.Name) and node.func.id == "range" and facts.builtin("range"):
        bounds = [_fold(arg) for arg in node.args]
        if node.keywords or not 1 <= len(bounds) <= 3 or None in bounds or (len(bounds) == 3 and bounds[2] == 0):
            return None
        return "nonempty" if range(*bounds) else "empty"  # type: ignore[arg-type]
    if (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "itertools"
            and node.func.attr == "product" and "itertools" in facts.modules and "itertools" not in facts.bound):
        if any(keyword.arg != "repeat" for keyword in node.keywords):
            return None
        sizes = [_size(arg, facts) for arg in node.args]
        if all(size == "nonempty" for size in sizes):
            return "nonempty"  # a negative or non-int repeat raises, which is red
        repeat = [keyword.value for keyword in node.keywords]
        if "empty" in sizes and (not repeat or (_fold(repeat[0]) or 0) >= 1):
            return "empty"
    return None


def _descends(statement: ast.stmt, facts: _Facts) -> bool:
    """Whether the body of ``statement`` runs whenever the statement does: a ``for`` (never an async one, never its ``else``)
    over something statically non-empty. A ``with`` may swallow the failure, and an ``if``, ``try`` or ``match`` may skip."""
    if isinstance(statement, ast.For):
        return _size(statement.iter, facts) == "nonempty"
    return False


def _leaves(statement: ast.stmt) -> bool:
    """Whether a ``continue`` or ``break`` of the loop whose body holds ``statement`` is inside it, at any depth outside a
    nested def, class or lambda and outside the body of a nested loop (its ``else`` belongs to this loop)."""
    stack: list[ast.AST] = [statement]
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.Continue, ast.Break)):
            return True
        if isinstance(node, (*_DEFS, ast.Lambda)):
            continue
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            stack.extend(node.orelse)
            continue
        stack.extend(ast.iter_child_nodes(node))
    return False


def _reached(body: list[ast.stmt], facts: _Facts) -> list[ast.stmt]:
    """The statements of ``body`` that run whenever the body runs to its end: its own, those of every ``for`` over something
    statically non-empty in it, and none after a statement that holds a ``continue`` or ``break`` of its own loop."""
    found: list[ast.stmt] = []
    for statement in body:
        found.append(statement)
        if _descends(statement, facts):
            found += _reached(statement.body, facts)  # type: ignore[attr-defined]
        if _leaves(statement):
            break
    return found


def _catches_a_failure(kind: ast.expr | None) -> bool:
    """Whether an ``except`` of ``kind`` catches a failed assert: a bare except, AssertionError or a parent of it, or a
    type the read cannot name."""
    if kind is None:
        return True
    if isinstance(kind, ast.Tuple):
        return any(_catches_a_failure(item) for item in kind.elts)
    name = kind.id if isinstance(kind, ast.Name) else kind.attr if isinstance(kind, ast.Attribute) else None
    return name is None or name in ("AssertionError", "Exception", "BaseException")


#: Calls whose value is never false: an object, a non-empty string or a tuple of five.
_ALWAYS_TRUE_CALLS = frozenset({"AssertionError", "ValueError", "chr", "hex", "object", "repr", "type", "urlsplit"})
#: The entries of WITNESS_VALUE_ATTRS that are methods: read without a call, a method is an object and always true.
_METHOD_ATTRS = frozenset({"encode", "join", "partition", "fullmatch", "startswith"})


def _falsy(node: ast.expr) -> bool:
    """Whether ``node`` is false by its shape: a falsy constant or an empty display."""
    if isinstance(node, ast.Constant):
        return not node.value
    return isinstance(node, (ast.Tuple, ast.List, ast.Set)) and not node.elts or isinstance(node, ast.Dict) and not node.keys


def _vacuous(node: ast.AST, facts: _Facts) -> bool:
    """Whether ``node`` is a comprehension that never yields: it iterates something statically empty, or has an ``if`` that is
    false by its shape."""
    return isinstance(node, ast.comprehension) and (_size(node.iter, facts) == "empty" or any(_falsy(test) for test in node.ifs))


def _chain_calls(node: ast.expr) -> bool:
    """Whether the chain of ``.value`` under an attribute or subscript reaches a call, whose result the test then reads."""
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return isinstance(node, ast.Call)


def _callee_decides(name: str, facts: _Facts) -> bool:
    """Whether a call of the plain name ``name`` can be false: a def of the witness module or one nested once in the witness,
    a name from-imported on the table, or a builtin on the table that no binding shadows (a local bound by assignment, as in
    ``f = repr``, is read as nothing)."""
    if name in facts.nested:
        return True
    if name in facts.bound:
        return False
    if name in facts.defs:
        return True
    if name in facts.froms:
        return name not in _ALWAYS_TRUE_CALLS
    return name in WITNESS_BUILTINS and name not in _ALWAYS_TRUE_CALLS and facts.builtin(name)


def _shape_decides(test: ast.expr, facts: _Facts) -> bool:
    if isinstance(test, ast.Constant):
        return test.value is False
    if isinstance(test, ast.Compare):
        return any(isinstance(node, (ast.Name, ast.Attribute, ast.Call)) for node in ast.walk(test))
    if isinstance(test, ast.Call):
        if isinstance(test.func, ast.Attribute):
            return True
        return isinstance(test.func, ast.Name) and _callee_decides(test.func.id, facts)
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return not isinstance(test.operand, ast.Constant) and _shape_decides(test.operand, facts)
    if isinstance(test, (ast.Attribute, ast.Subscript)):
        return _chain_calls(test) and not (isinstance(test, ast.Attribute) and test.attr in _METHOD_ATTRS)
    if isinstance(test, ast.BoolOp):
        return all(_shape_decides(value, facts) for value in test.values)
    return False


def _decides(test: ast.expr, facts: _Facts) -> bool:
    """Whether an assert of ``test`` checks anything. An allow-list of shapes: the constant False (a failure on purpose); a
    comparison that reads a name, attribute or call; a call of an attribute, of a def, of an imported name or of a builtin
    that can be false; an attribute or subscript of a call's result that is no method; ``not`` of any of these (never of a
    constant); and ``and``/``or`` of them. A bare name, a display, a generator, an f-string, a constant other than False,
    a sum or a lambda decides nothing. Whatever its shape, a test with a comprehension that never yields decides nothing."""
    return not any(_vacuous(node, facts) for node in ast.walk(test)) and _shape_decides(test, facts)


def _witness_live(fn: ast.FunctionDef, tree: ast.Module) -> str | None:
    """Why the witness ``fn`` can pass without checking anything, or None. It takes no argument; it has an assert that
    decides something, or a raise, that it reaches whenever it runs to its end (``_reached``, ``_decides``); it does not
    return; and nothing in it catches a failed assert. (A decorator, a yield, an await and a ``with`` are outside the
    witness grammar.) ``tree`` is the witness module: the names a static read of ``fn`` leans on."""
    a = fn.args
    if a.posonlyargs or a.args or a.vararg or a.kwonlyargs or a.kwarg:
        return "takes an argument"
    own = _own(fn.body)
    if any(isinstance(node, ast.Return) for node in own):
        return "returns"
    if any(isinstance(node, ast.ExceptHandler) and _catches_a_failure(node.type) for node in own):
        return "catches a failed assert"
    facts = _facts(tree, fn)
    if not any(isinstance(s, ast.Raise) or (isinstance(s, ast.Assert) and _decides(s.test, facts)) for s in _reached(fn.body, facts)):
        return "asserts nothing that it always reaches"
    return None


# ---- the witness grammar: an allow-list -----------------------------------------------------------------------------------
#
# A witness runs in the launcher's own process, so a witness that reaches the launcher (its frame, its globals, the import
# table, the process) can print the launcher's proof or end the process with it. A list of what is refused never closes
# that: Python reaches sys.modules through os.sys, importlib.sys, (sys,)[0] and more. So the witness module is read against
# what it MAY contain, and anything else is refused with the kind of thing it is (node, import, attribute, name, call,
# bound again, store). Each name below is one the 17 real witnesses use (the census of the module at 63d3a4d6), with the
# witness that needs it; ``test_the_witness_grammar_is_the_census_of_the_real_witnesses`` holds the table to that census,
# so a name nobody uses cannot sit on it. A new witness that needs a name off the table adds it here with its reason, in
# the same diff as the witness, and a reviewer reads both. With no ``print`` and no ``os``, a witness can neither write a
# verdict line nor end the process early, whatever it reads; the launcher's own checks stay as a second line.

#: The node types a witness module may hold, each with what needs it.
WITNESS_NODES: dict[str, str] = {
    "Module": "the module", "Expr": "the docstring and calls as statements", "Import": "import of a stdlib module",
    "ImportFrom": "from-import", "alias": "an imported name", "FunctionDef": "a witness or a helper",
    "arguments": "a def's parameters", "arg": "a helper's parameter (_refused, observation)", "Assign": "a name bound",
    "AnnAssign": "an annotated binding (_ANSWER, nested, values)", "AugAssign": "w182 counts (seen += 1)",
    "For": "a loop over the inputs", "If": "w182 skips what _origin refuses", "Try": "w064 and _refused read a refusal",
    "ExceptHandler": "the refusal that is read", "Raise": "w064 fails on an instant it should refuse",
    "Assert": "the fact", "Return": "a helper's value (_refused, observation)", "Continue": "w064 and w182 go on",
    "BoolOp": "and/or in a fact", "And": "and", "Or": "or", "BinOp": "arithmetic of the inputs", "Add": "+",
    "Sub": "-", "Mult": "*", "Pow": "**", "LShift": "<<", "BitOr": "| of re flags", "UnaryOp": "- and not",
    "USub": "unary -", "Not": "not", "Compare": "a comparison", "Eq": "==", "Gt": ">", "In": "in", "NotIn": "not in",
    "Is": "is", "IsNot": "is not", "Call": "a call", "keyword": "a keyword argument", "Attribute": "a dotted name",
    "Subscript": "an index or a generic annotation", "Name": "a name", "Load": "a read", "Store": "a binding",
    "Constant": "a literal", "List": "a list display", "Tuple": "a tuple display", "Dict": "a dict display",
    "JoinedStr": "an f-string message", "FormattedValue": "a value in an f-string",
    "GeneratorExp": "all() and sum() over the inputs", "comprehension": "the loop of a generator",
}
#: ``import X`` (never ``as``): the standard-library modules a witness may import, and the attributes it may read of each.
WITNESS_MODULES: dict[str, dict[str, str]] = {
    "ast": {"parse": "w145 parses passport_check", "walk": "w145", "Constant": "w145 counts one constant"},
    "inspect": {"getsource": "w145 reads passport_check's source"},
    "itertools": {"product": "w182 and w193 enumerate every short URL"},
    "json": {"dumps": "w148 writes an answer body"},
    "re": {"compile": "w187 compiles a pattern", "ASCII": "w187", "IGNORECASE": "w187"},
}
#: ``from X import Y`` of the standard library (never ``as``), each with what needs it.
WITNESS_FROM: dict[str, str] = {
    "__future__.annotations": "annotations stay text", "typing.Any": "annotations of answers",
    "urllib.parse.urlsplit": "w182 and w193 split URLs",
}
#: The attributes a witness may read of a value (anything that is not an imported module).
WITNESS_VALUE_ATTRS: dict[str, str] = {
    "code": "w117 reads a decision's code", "encode": "w148 encodes an answer", "path": "w182 reads a URL's path",
    "query": "w193 reads a URL's query", "join": "w182 and w193 join URL parts", "partition": "w157 splits a query",
    "fullmatch": "w187 matches a pattern", "pattern": "w187 reads a pattern's text", "value": "w145 reads a constant",
    "startswith": "w171 and w182 read a prefix",
}
#: The builtins a witness may name; ``type`` only as a call of one argument (three arguments build a class).
WITNESS_BUILTINS: dict[str, str] = {
    "AssertionError": "w064 fails", "ValueError": "w064 reads a refusal", "all": "w013 and w305",
    "bool": "w187", "chr": "w187", "dict": "an annotation", "hex": "w187's message", "int": "w064 and annotations",
    "isinstance": "w013, w063, w064, w315", "len": "_refused", "list": "an annotation", "object": "w315 and annotations",
    "range": "a loop", "repr": "w193's message", "str": "w013 and w315", "sum": "w145", "tuple": "an annotation",
    "type": "w315",
}


def _first_party(root: Path, name: str) -> frozenset[str] | None:
    """The names module ``name`` of the package under ``SOURCES`` binds at its top level by a def, a class or an
    assignment (never by an import, which would hand over another module), or None when there is no such module."""
    try:
        tree = ast.parse((root / SOURCES / f"{name}.py").read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    own: set[str] = set()
    imported: set[str] = set()
    for statement in tree.body:
        if isinstance(statement, _DEFS):
            own.add(statement.name)
        elif isinstance(statement, ast.Assign):
            own.update(t.id for t in statement.targets if isinstance(t, ast.Name))
        elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
            own.add(statement.target.id)
        elif isinstance(statement, (ast.Import, ast.ImportFrom)):
            imported.update(alias.asname or alias.name.split(".")[0] for alias in statement.names)
    return frozenset(name for name in own - imported if not _dunder(name))


def _witness_top(tree: ast.Module, root: Path) -> tuple[dict[str, str], dict[str, frozenset[str]], set[str], str | None]:
    """The top level of the witness module: a docstring, imports of the table, defs with no decorator, and single-name
    assignments of literals, each name bound once. Returns the stdlib modules imported (local name to module),
    the first-party modules imported (local name to the names they bind), every top-level name, and why not."""
    modules: dict[str, str] = {}
    own: dict[str, frozenset[str]] = {}
    top: set[str] = set()
    for index, statement in enumerate(tree.body):
        where = f"line {statement.lineno}"
        bound: list[str]
        if index == 0 and isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant):
            continue
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.name not in WITNESS_MODULES or alias.asname:
                    return {}, {}, top, f"{where}: import: import {alias.name} is not on the witness grammar's table"
                modules[alias.name] = alias.name
            bound = [alias.name for alias in statement.names]
        elif isinstance(statement, ast.ImportFrom):
            package = SOURCES.name
            for alias in statement.names:
                if statement.level == 0 and statement.module == package and alias.name != "*":
                    names = _first_party(root, alias.name)
                    if names is None:
                        return {}, {}, top, f"{where}: import: {package}.{alias.name} is no module of the package"
                    own[alias.asname or alias.name] = names
                elif statement.level or alias.asname or f"{statement.module}.{alias.name}" not in WITNESS_FROM:
                    return {}, {}, top, f"{where}: import: from {statement.module or '.'} import {alias.name} is not on the table"
            bound = [alias.asname or alias.name for alias in statement.names]
        elif isinstance(statement, ast.FunctionDef):
            if statement.decorator_list:
                return {}, {}, top, f"{where}: decorator: {statement.name} has one"
            bound = [statement.name]
        elif (isinstance(statement, ast.Assign) and len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name)) or (
                isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name) and statement.value is not None):
            try:
                ast.literal_eval(statement.value)  # type: ignore[arg-type]
            except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
                return {}, {}, top, f"{where}: top-level: an assignment of something other than a literal"
            target = statement.targets[0] if isinstance(statement, ast.Assign) else statement.target
            bound = [target.id] if isinstance(target, ast.Name) else []
        else:
            return {}, {}, top, f"{where}: top-level: a {type(statement).__name__} statement"
        for name in bound:
            if name in top:
                return {}, {}, top, f"{where}: bound again: {name} is bound twice"
            top.add(name)
    return modules, own, top, None


def _witness_grammar(tree: ast.Module, root: Path) -> str | None:
    """Why the witness module is outside the witness grammar (the allow-list above), or None. Every node is of a type on
    the table; the top level is as ``_witness_top`` reads it; an imported stdlib module is read only through an attribute
    on its table, a first-party module only through a name it binds itself (or whole, by ``inspect.getsource``), any other
    value only through an attribute on the value table; a name is a top-level name, a local of the module or a builtin on
    the table; no top-level name is bound again inside a def; nothing stores into an attribute or into a top-level name.
    A witness that can skip its own assert (behind a ``try``, an ``if``) is refused by ``_witness_live``."""
    for node in ast.walk(tree):
        if type(node).__name__ not in WITNESS_NODES:
            return f"line {getattr(node, 'lineno', 0)}: node: a {type(node).__name__} is not on the witness grammar's table"
    modules, own, top, why = _witness_top(tree, root)
    if why is not None:
        return why
    inner = [node for statement in tree.body if isinstance(statement, ast.FunctionDef)
             for part in (statement.args, *statement.body) for node in ast.walk(part)]
    local = {n.id for n in inner if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
    local |= {n.arg for n in inner if isinstance(n, ast.arg)} | {n.name for n in inner if isinstance(n, _DEFS)}
    local |= {n.name for n in inner if isinstance(n, ast.ExceptHandler) and n.name}
    rebound = sorted(local & top)
    if rebound:
        return f"bound again: the top-level name {rebound[0]} is bound again inside a def"
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    for node in ast.walk(tree):
        where = f"line {getattr(node, 'lineno', 0)}"
        up = parents.get(node)
        if isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load) and isinstance(node.value, ast.Name) and node.value.id in top:
            return f"{where}: store: into the top-level {node.value.id}"
        if isinstance(node, ast.Attribute):
            base = node.value.id if isinstance(node.value, ast.Name) else None
            if not isinstance(node.ctx, ast.Load):
                return f"{where}: store: into the attribute {node.attr}"
            allowed: dict[str, str] | frozenset[str]
            if base in modules:
                allowed = WITNESS_MODULES[modules[base]]
            elif base in own:
                allowed = own[base]
            else:
                allowed = WITNESS_VALUE_ATTRS
            if node.attr not in allowed:  # no table holds a dunder: _first_party leaves them out
                return f"{where}: attribute: {base or 'a value'}.{node.attr} is not on the witness grammar's table"
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            dotted = isinstance(up, ast.Attribute) and up.value is node
            if node.id in modules and not dotted:
                return f"{where}: name: the module {node.id} is used as a value"
            if node.id in own and not dotted and not (
                    isinstance(up, ast.Call) and up.args == [node] and not up.keywords and isinstance(up.func, ast.Attribute)
                    and isinstance(up.func.value, ast.Name) and modules.get(up.func.value.id) == "inspect"
                    and up.func.attr == "getsource"):
                return f"{where}: name: the module {node.id} is used as a value other than by inspect.getsource"
            if node.id not in top and node.id not in local and node.id not in WITNESS_BUILTINS:
                return f"{where}: name: {node.id} is not on the witness grammar's table"
            if node.id == "type" and node.id not in local | top and not (
                    isinstance(up, ast.Call) and up.func is node and len(up.args) == 1 and not up.keywords):
                return f"{where}: call: type other than of one argument"
    return None


def _witness_defs(root: Path, names: list[str]) -> tuple[dict[str, int], str | None]:
    """The line of the def of each witness in ``names`` and None, or no line and why the witness module cannot serve
    them (S5): the module is outside the witness grammar, or a name is no live function of it."""
    try:
        tree = ast.parse((root / WITNESSES).read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError) as err:
        return {}, f"{WITNESSES}: {type(err).__name__}: {err}"
    why = _witness_grammar(tree, root)
    if why is not None:
        return {}, f"{WITNESSES}: outside the witness grammar: {why}"
    defs = {s.name: s for s in tree.body if isinstance(s, ast.FunctionDef)}
    lines: dict[str, int] = {}
    for name in names:
        if name not in defs:
            return {}, f"witness {name!r} is no function of {WITNESSES}"
        why = _witness_live(defs[name], tree)
        if why is not None:
            return {}, f"witness {name!r} {why}"
        lines[name] = defs[name].lineno
    return lines, None


def _witness_problem(root: Path, names: list[str]) -> str | None:
    """Why the witness module cannot serve ``names``, or None."""
    return _witness_defs(root, names)[1]


@dataclass
class Checked:
    """What the static checks found: the entries that matched a mutant (by its number), and the lines to print."""

    entries: dict[int, dict[str, Any]] = field(default_factory=dict)
    total: int = 0
    orphan: int = 0
    drift: int = 0
    bad: str | None = None
    lines: list[str] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return bool(self.bad or self.orphan or self.drift)

    def refuse(self, why: str) -> None:
        self.bad = self.bad or why
        self.lines.append(f"REGISTRY bad: {why}")


def check_registry(root: Path, ids: list[tuple[str, str, str, str, str]]) -> Checked:
    """The static checks of the registry (S1 to S5): its grammar and order, that it is exactly the reviewed set, that each
    entry is one current mutant, that every name it leans on is bound once and reached by no computed name, that every
    digest and distribution is as recorded, that every call-site set is exact, and that every witness is live."""
    checked = Checked()
    entries, why = load_registry(root)
    if why is not None:
        checked.refuse(why)
        return checked
    checked.total = len(entries)
    keys = {_key(e) for e in entries}
    for key in sorted(keys - REVIEWED.keys()):
        checked.refuse(f"an entry outside the reviewed set: {key}")
    for key in sorted(REVIEWED.keys() - keys):
        checked.refuse(f"a reviewed entry is not in the registry: {key}")
    for entry in entries:  # the drift checks below still run: a changed entry and a moved premise are both reported
        if _key(entry) in REVIEWED and entry_digest(entry) != REVIEWED[_key(entry)]:
            checked.refuse(f"an entry differs from its reviewed content: {_key(entry)}")
    if not entries:
        return checked
    if witness_digest(root) != REVIEWED_WITNESSES:
        checked.refuse("the witness module differs from its reviewed text")
    _, why = _witness_defs(root, sorted({e["witness"] for e in entries}))
    if why is not None:
        checked.refuse(why)
    scan = _Scan(root)
    modules = scan.sources()
    for entry in entries:
        scan.tree(entry["path"])
        for premise in entry["premises"]:
            if "path" in premise:
                scan.tree(premise["path"])
    for problem in scan.problems:
        checked.refuse(problem)
    for line in scan.sites():
        checked.refuse(f"a name is reached by a computed one, so no premise or call-site set is provable: {line}")
    index = {(p, s, b, a): n for n, (p, s, b, a, _) in enumerate(ids, 1)}
    last = 0
    for entry in entries:
        number = index.get((entry["path"], entry["scope"], entry["before"], entry["after"]))
        if number is None:
            checked.orphan += 1
            checked.lines.append(f"EQUIVALENT_ORPHAN {entry['path']} {entry['scope']} {entry['before'][:16]} {entry['after'][:16]}")
            continue
        if number < last:
            checked.refuse(f"the entries are not in ascending mutant order: {number:03d} after {last:03d}")
        last = max(last, number)
        checked.entries[number] = entry
        broken = [] if ids[number - 1][4] == entry["holder"] else ["holder"]
        if entry["scope"] != "<module>":
            _, why = scan.premise(entry["path"], entry["scope"])
            if why is not None:
                checked.refuse(f"entry {number:03d}: its own scope is not statically digestible: {why}")
        for premise in entry["premises"]:
            if "dist" in premise:
                try:
                    current = importlib.metadata.version(premise["dist"])
                except importlib.metadata.PackageNotFoundError:
                    current = None
                if current != premise["version"]:
                    broken.append(f"{premise['dist']}=={premise['version']}")
                continue
            digest, why = scan.premise(premise["path"], premise["scope"])
            if digest is None and why is not None and " is bound " in why:
                checked.refuse(f"entry {number:03d}: the premise {premise['path']}:{premise['scope']} is not statically digestible: {why}")
            elif digest != premise["digest"]:
                broken.append(f"{premise['path']}:{premise['scope']}")
        for helper, where in entry.get("callsites", {}).items():
            if _callers(modules, helper) != where:
                broken.append(f"callsites {helper}")
        for what in broken:
            checked.drift += 1
            checked.lines.append(f"EQUIVALENT_DRIFT {number:03d} {what}")
    return checked


#: The child that runs witnesses. It reads the run's nonce from its stdin before any witness module code runs, compiles the
#: witness module itself, and calls a name only when the object bound to it is a plain function whose code is the code of
#: the def that S5 read (no decorator, no rebinding, no other globals, no defaults). Its proof is its own: a line
#: ``WITNESS ok <nonce> <name>`` after each call that returned, and ``WITNESSES done <nonce>`` after the last. A witness that
#: prints a verdict, or ends the process early, proves nothing without the nonce. Residual: a witness runs in this process,
#: so code that reads this frame could read the nonce; the witness grammar refuses every form of the scan's list that
#: reaches a frame or a namespace, so that takes a form outside the list.
_WITNESS_LAUNCHER = """\
import importlib.util, sys, types
NONCE = sys.stdin.readline().strip()
sys.stdin.close()
FUNCTION, CODE = types.FunctionType, types.CodeType
PATH = sys.argv[1]
NAMES = sys.argv[2::2]
LINES = [int(line) for line in sys.argv[3::2]]
if sys.flags.optimize:
    for name in NAMES:
        print(f"WITNESS red {name}: the interpreter runs with -O, which drops every assert", flush=True)
    sys.exit(1)
with open(PATH, "rb") as handle:
    SOURCE = handle.read()
EXPECTED = {}
PENDING = [compile(SOURCE, PATH, "exec", dont_inherit=True)]
while PENDING:
    for CONST in PENDING.pop().co_consts:
        if isinstance(CONST, CODE):
            EXPECTED.setdefault((CONST.co_name, CONST.co_firstlineno), CONST)
            PENDING.append(CONST)
SPEC = importlib.util.spec_from_file_location("witnesses", PATH)
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules["witnesses"] = MODULE
SPEC.loader.exec_module(MODULE)
NAMESPACE = MODULE.__dict__
RED = 0
for NAME, LINE in zip(NAMES, LINES):
    FN = NAMESPACE.get(NAME)
    if not (type(FN) is FUNCTION and FN.__code__ == EXPECTED.get((NAME, LINE)) and FN.__globals__ is NAMESPACE
            and FN.__closure__ is None and FN.__defaults__ is None and FN.__kwdefaults__ is None):
        RED += 1
        print(f"WITNESS red {NAME}: the object bound to it is not the def at line {LINE} that the static check read", flush=True)
        continue
    try:
        FN()
    except BaseException as err:
        RED += 1
        print(f"WITNESS red {NAME}: {type(err).__name__}: {' '.join(str(err).split())[:300]}", flush=True)
    else:
        print(f"WITNESS ok {NONCE} {NAME}", flush=True)
print(f"WITNESSES done {NONCE}", flush=True)
sys.exit(1 if RED else 0)
"""


def run_witnesses(root: Path, src: str, names: list[str], label: str) -> list[str]:
    """The witnesses ``names`` run in one process on the unmutated copy ``root`` with that copy's environment: a line
    ``WITNESS red <name>: <why>`` for each that is not green, and none for green ones. A witness is green only when the
    launcher printed its ok line with this run's nonce and then its own last line, and ended with status 0."""
    if not names:
        return []
    if witness_digest(root) != REVIEWED_WITNESSES:
        return [f"WITNESS red {name}: the witness module of this copy differs from its reviewed text in {label}" for name in names]
    lines, why = _witness_defs(root, names)
    if why is not None:
        return [f"WITNESS red {name}: {why} in {label}" for name in names]
    nonce = secrets.token_hex(16)
    argv = [sys.executable, "-c", _WITNESS_LAUNCHER, str(root / WITNESSES), *(word for n in names for word in (n, str(lines[n])))]
    try:
        done = subprocess.run(argv, input=nonce + "\n", cwd=root, env=_env(src), capture_output=True, encoding="utf-8",
                              errors="replace", check=False, timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return [f"WITNESS red {name}: ran past {TIMEOUT_S} s in {label}" for name in names]
    out = done.stdout.splitlines()
    finished = f"WITNESSES done {nonce}" in out and done.returncode in (0, 1)
    ok = {line.split(" ", 3)[3] for line in out if line.startswith(f"WITNESS ok {nonce} ")} if finished else set()
    red = [line for line in out if line.startswith("WITNESS red ")]
    said = {line.split(" ", 3)[2].rstrip(":") for line in red}
    tail = " | ".join((done.stdout + done.stderr).splitlines()[-3:])
    red += [f"WITNESS red {name}: no verdict of the launcher in {label} (status {done.returncode}) {tail}"
            for name in names if name not in ok and name not in said]
    if not red and done.returncode != 0:
        red = [f"WITNESS red {name}: the launcher ended with status {done.returncode} in {label}" for name in names]
    return red


def _toml(text: str) -> str:
    if not text.isascii():
        raise ValueError("a registry text is ASCII")
    return json.dumps(text)


def entry_text(root: Path, ids: list[tuple[str, str, str, str, str]], number: int, *, klass: str, reason: str,
               premises: list[str], dists: list[str], helpers: list[str], witness: str) -> str:
    """The registry entry of mutant ``number``, every digest and every call-site set read from the code. ``premises`` are
    ``path:scope`` of the statements the reason leans on, ``dists`` the distributions, ``helpers`` the names whose callers
    the reason needs. Nothing generated is ever typed by hand, and the entry is checked by the reader's own grammar before
    it is written, so this never prints what the checker refuses."""
    path, scope, before, after, holder = ids[number - 1]
    scan = _Scan(root)
    modules = scan.sources()
    table: list[dict[str, str]] = []
    for spec in premises:
        where, _, name = spec.rpartition(":")
        digest, why = scan.premise(where, name)
        if digest is None:
            raise ValueError(f"premise {spec!r} is not in the code: {why}")
        table.append({"path": where, "scope": name, "digest": digest})
    for dist in dists:
        try:
            version = importlib.metadata.version(dist)
        except importlib.metadata.PackageNotFoundError:
            raise ValueError(f"distribution {dist!r} is not installed") from None
        table.append({"dist": dist, "version": version})
    entry: dict[str, Any] = {"path": path, "scope": scope, "before": before, "after": after, "holder": holder,
                             "class": klass, "reason": reason, "premises": table, "witness": witness}
    if helpers:
        entry["callsites"] = {helper: _callers(modules, helper) for helper in helpers}
    if scan.problems:
        raise ValueError(scan.problems[0])
    why = _entry_problem(entry)
    if why is not None:
        raise ValueError(why)
    lines = ["[[equivalent]]", *(f"{key} = {_toml(entry[key])}" for key in ("path", "scope", "before", "after", "holder",
                                                                              "class", "reason")), "premises = ["]
    lines += ["  { " + ", ".join(f"{key} = {_toml(value)}" for key, value in premise.items()) + " }," for premise in table]
    lines.append("]")
    if helpers:
        lines.append("callsites = { " + ", ".join(
            f"{_toml(h)} = [{', '.join(_toml(c) for c in sites)}]" for h, sites in entry["callsites"].items()) + " }")
    lines.append(f"witness = {_toml(witness)}")
    return "\n".join(lines) + "\n"


def _jobs(text: str) -> int:
    try:
        jobs = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
    if jobs < 1:
        raise argparse.ArgumentTypeError(f"{jobs} is below 1")
    return jobs


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mutate_ai_passport.py", allow_abbrev=False,
                                     description="Mutation check of the AI Passport roles.")
    parser.add_argument("mode", nargs="?", choices=("anchors", "equivalents"),
                        help="anchors: check the targets and the registry, run no test; "
                             "equivalents --print N: print the registry entry of mutant N")
    parser.add_argument("--jobs", type=_jobs, default=1, metavar="N", help="workers, each on its own copy (default 1)")
    parser.add_argument("--report", action="store_true",
                        help="exit 0 when every mutant has a verdict, survivors included (the MUTANTS line has the count)")
    entry = parser.add_argument_group("equivalents --print", "the facts of one entry; the digests are read from the code")
    entry.add_argument("--print", dest="number", type=int, metavar="N", help="the number of the mutant")
    entry.add_argument("--class", dest="klass", choices=CLASSES, help="how the mutant is equivalent")
    entry.add_argument("--reason", help="why no input at the boundary tells the two apart (ASCII)")
    entry.add_argument("--witness", help="the function of the witness module that asserts the reason's facts")
    entry.add_argument("--premise", action="append", default=[], metavar="PATH:SCOPE",
                       help="a statement the reason leans on (repeatable)")
    entry.add_argument("--dist", action="append", default=[], metavar="NAME", help="a distribution the reason leans on")
    entry.add_argument("--callsites", action="append", default=[], metavar="HELPER",
                       help="a helper whose exact set of callers the reason needs")
    return parser


def _label(number: int) -> str:
    path, old, new = MUTANTS[number - 1]
    return f"{path.stem} {old.strip()!r} -> {new.strip()!r}".replace("\n", " ")[:150]


def main(argv: list[str]) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    jobs: int = args.jobs
    facts = (args.number, args.klass, args.reason, args.witness, args.premise, args.dist, args.callsites)
    if args.mode == "equivalents" and not all(fact is not None for fact in facts[:4]):
        parser.error("equivalents needs --print, --class, --reason and --witness")
    if args.mode != "equivalents" and any(facts):
        parser.error("--print and the facts of an entry belong to the equivalents mode")
    here = Path.cwd()
    try:  # a mutated module that cannot be read, decoded or parsed is no list of mutants: refused, never a traceback
        texts = {path: (here / path).read_text(encoding="utf-8") for path in {path for path, _, _ in MUTANTS}}
        for path, text in texts.items():
            ast.parse(text, filename=path.as_posix())
    except (OSError, ValueError, SyntaxError, RecursionError, MemoryError) as err:
        print(f"SOURCE bad: {type(err).__name__}: {' '.join(str(err).split())[:200]}")
        return 2
    bad = [i for i, (path, old, _) in enumerate(MUTANTS, 1) if texts[path].count(old) != 1]
    for i in bad:
        print(f"BAD_ANCHOR {i:03d} {MUTANTS[i - 1][1]!r}")
    if args.mode == "anchors":
        print(f"ANCHORS total={len(MUTANTS)} bad={len(bad)}")
    elif bad:
        print(f"MUTANTS total={len(MUTANTS)} bad_anchor={len(bad)}")
    if bad:
        return 1
    ids = identities(here)
    problems = identity_problems(ids)
    for line in problems:
        print(line)
    if problems:
        if args.mode != "anchors":
            print(f"MUTANTS total={len(MUTANTS)} bad_mutant={len(problems)}")
        return 1
    if args.mode == "equivalents":
        if not 1 <= args.number <= len(MUTANTS):
            parser.error(f"there is no mutant {args.number}")
        try:
            print(entry_text(here, ids, args.number, klass=args.klass, reason=args.reason, premises=args.premise, dists=args.dist,
                             helpers=args.callsites, witness=args.witness), end="")
        except ValueError as err:
            print(f"REGISTRY bad: {err}")
            return 2
        return 0
    checked = check_registry(here, ids)
    names = sorted({entry["witness"] for entry in checked.entries.values()})

    def registry_summary(witness_red: int) -> str:
        return (f"REGISTRY entries={checked.total} orphan={checked.orphan} drift={checked.drift} "
                f"witness_red={witness_red}")

    def registry_line(witness_red: int) -> None:
        print("\n".join([*checked.lines, registry_summary(witness_red)]), flush=True)

    if checked.failed:
        registry_line(0)
        return 2
    if args.mode == "anchors":
        red = run_witnesses(here, str(here / "src"), names, str(here))
        print("\n".join([*red, registry_summary(len(red))]), flush=True)
        return 2 if red else 0
    results: dict[int, str] = {}
    out = threading.Lock()
    with tempfile.TemporaryDirectory(prefix="mutate-ai-passport-") as tmp:
        roots = []
        for worker in range(jobs):
            root = Path(tmp) / f"w{worker}"
            shutil.copytree(here, root, ignore=shutil.ignore_patterns(".venv", "__pycache__", ".git", ".mypy_cache"))
            roots.append(root)
        env_python = [str(root / "src") for root in roots]  # the tests import probity_records from the copy
        # The control runs where the mutants run: in each copy, with that copy's environment, before any mutant. A test
        # that holds in the checkout and fails in a copy would otherwise turn every mutant into a kill.
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            red = [why for why in pool.map(lambda w: control(roots[w], env_python[w], f"worker copy w{w}"), range(jobs))
                   if why is not None]
        if red:
            print("\n".join(red), flush=True)
            return 2
        # The witnesses run on the same unmutated copies, before any mutant: a premise that holds only in the checkout
        # would let a registered mutant pass for a reason that is not true where the mutants run.
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            reds = [line for lines in pool.map(lambda w: run_witnesses(roots[w], env_python[w], names, f"worker copy w{w}"),
                                               range(jobs)) for line in lines]
        registry_line(len(reds))
        if reds:
            print("\n".join(reds), flush=True)
            return 2

        def run(worker: int) -> None:
            for number in range(worker + 1, len(MUTANTS) + 1, jobs):
                found = killed_in(roots[worker], env_python[worker], number)
                if not _VERDICT.fullmatch(found):
                    raise RuntimeError(f"mutant {number} ended with no verdict: {found!r}")
                results[number] = found
                with out:  # one whole line the moment the mutant ends: a run cut short keeps what it measured
                    sys.stdout.write(f"MUTANT {number:03d} {found}: {_label(number)}\n")
                    sys.stdout.flush()

        with ThreadPoolExecutor(max_workers=jobs) as pool:
            list(pool.map(run, range(jobs)))
    assert sorted(results) == list(range(1, len(MUTANTS) + 1)), "a mutant has no verdict"
    # An entry counts only when its mutant read exactly SURVIVED; any other verdict (a kill, a clock, an error) means the
    # entry no longer explains a survivor, and it is counted as not killed so that the line a lander reads turns red.
    stale = sorted(n for n in checked.entries if results[n] != "SURVIVED")
    equivalent = sorted(n for n in checked.entries if results[n] == "SURVIVED")
    for n in stale:
        print(f"EQUIVALENT_STALE {n:03d} {results[n]}")
    for n in equivalent:
        print(f"EQUIVALENT {n:03d} {checked.entries[n]['class']} {checked.entries[n]['scope']}")
    survived = sum(found == "SURVIVED" for found in results.values())
    error = sum(found.startswith("ERROR") for found in results.values())
    timed_out = sum(found == "timeout" for found in results.values())
    memory = sum(found == "killed_memory" for found in results.values())
    invalid = sum(found == "invalid" for found in results.values())
    loose = sum(1 for n, found in results.items() if n not in checked.entries
                and (found == "SURVIVED" or found.startswith("ERROR") or found == "invalid"))
    not_killed = len(stale) + loose
    print(summary_line(len(MUTANTS), not_killed, survived, len(equivalent), len(stale), error, timed_out, memory, invalid),
          flush=True)
    return 1 if not_killed and not args.report else 0


def summary_line(total: int, not_killed: int, survived: int, equivalent: int, stale: int, error: int, timed_out: int,
                 memory: int, invalid: int) -> str:
    """The last line of a run. A lander reads its prefix ``MUTANTS total=T not_killed=N `` and the fields in this order."""
    return (f"MUTANTS total={total} not_killed={not_killed} survived={survived} equivalent={equivalent} stale={stale} "
            f"error={error} timeout={timed_out} killed_memory={memory} invalid={invalid}")


def killed_in(root: Path, src: str, number: int) -> str:
    """Mutant ``number`` on the copy at ``root``, with that copy's ``src`` first on the import path."""
    path, old, new = MUTANTS[number - 1]
    target = root / path
    original = target.read_text(encoding="utf-8")
    mutated = original.replace(old, new)
    try:  # a module that does not compile can fail only as a test that imports it late, and that reads as a kill
        compile(mutated, str(path), "exec", dont_inherit=True)
    except (SyntaxError, ValueError, OverflowError, RecursionError, MemoryError):
        return "invalid"
    try:
        target.write_text(mutated, encoding="utf-8")
        return verdict(run_tests(root, env=_env(src), timeout=TIMEOUT_S).returncode)
    except subprocess.TimeoutExpired:
        return "timeout"
    finally:
        target.write_text(original, encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
