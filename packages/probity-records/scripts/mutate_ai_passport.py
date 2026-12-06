#!/usr/bin/env python3
"""Mutation check of the AI Passport roles: apply each mutant in turn; the role tests must turn red every time.

The verifier and issuer (``ai_passport.py``) and the Revocation Check v1 responder (``ai_passport_responder.py``) are
guards from the first line to the last: each refusal in them is a branch, a bound or a comparison that a test must hold.
Every mutant below removes or weakens exactly one guard (a refusal turned off, a bound moved by one, a comparison
loosened, a type check dropped). ``tests/test_ai_passport.py`` and ``tests/test_ai_passport_responder.py`` must fail on
each one.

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
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

V = Path("src/probity_records/ai_passport.py")
R = Path("src/probity_records/ai_passport_responder.py")
TESTS = ("tests/test_ai_passport.py", "tests/test_ai_passport_responder.py")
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
    (V, 'unresolvable = _parent(passport)\n    if unresolvable is not None:\n        return Verdict(DENY, "parent", unresolvable)',
        'unresolvable = None\n    if unresolvable is not None:\n        return Verdict(DENY, "parent", unresolvable)'),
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
    (V, 'return Verdict(ACCEPT, "revocation", "", passport, attributed)', 'return Verdict(ACCEPT, "revocation", "", passport, None)'),
    (V, 'return Verdict(ACCEPT, "revocation", "", passport, attributed)', 'return Verdict(ACCEPT, "revocation", "", None, attributed)'),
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


def _canon(node: ast.AST) -> str:
    """``node`` as text that no layout, comment or interpreter version changes. ``ast.dump`` is not that: Python 3.13
    leaves out the empty and ``None`` fields that 3.12 prints, so one tree has two dumps. Here a node is its class name and
    its fields in order, with ``None`` and empty lists left out (a constant is the one node that keeps its ``None``)."""
    def walk(value: object) -> object:
        if isinstance(value, ast.Constant):
            return ["Constant", type(value.value).__name__, repr(value.value)]
        if isinstance(value, ast.AST):
            return [type(value).__name__, *([name, walk(item)] for name, item in ast.iter_fields(value)
                                            if name not in ("kind", "type_comment") and item is not None
                                            and not (isinstance(item, list) and not item))]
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


def _modules(root: Path) -> dict[str, ast.Module]:
    base = root / SOURCES
    found: dict[str, ast.Module] = {}
    for path in sorted(base.rglob("*.py")):
        parts = path.relative_to(base).with_suffix("").parts
        found[".".join(parts[:-1] if parts[-1] == "__init__" else parts) or "<package>"] = ast.parse(path.read_text(encoding="utf-8"))
    return found


def callers(root: Path, helper: str) -> list[str]:
    """Every place under ``SOURCES`` that names ``helper``, as ``module:qualname`` (``<module>`` outside any def): a name
    that is read, an attribute of that name, an import of it (and then each read of the name it is imported as), and a
    string that is that name (``getattr``, ``__all__``). A new caller anywhere is a new element."""
    found: set[str] = set()
    for module, tree in _modules(root).items():
        aliases = {helper}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                aliases.update(a.asname or a.name for a in node.names if a.name == helper)
        found.update(_references(tree, module, helper, aliases, []))
    return sorted(found)


def _references(node: ast.AST, module: str, helper: str, aliases: set[str], names: list[str]) -> set[str]:
    found: set[str] = set()
    for child in ast.iter_child_nodes(node):
        if ((isinstance(child, ast.Name) and child.id in aliases) or (isinstance(child, ast.Attribute) and child.attr == helper)
                or (isinstance(child, ast.Constant) and child.value == helper)
                or (isinstance(child, ast.ImportFrom) and any(a.name == helper for a in child.names))):  # fmt: skip
            found.add(f"{module}:{'.'.join(names) or '<module>'}")
        found |= _references(child, module, helper, aliases, [*names, child.name] if isinstance(child, _DEFS) else names)
    return found


def _statement(tree: ast.Module, scope: str) -> ast.AST | None:
    """The def, class or assignment ``scope`` names (dotted for a method), or None."""
    body: list[ast.stmt] = tree.body
    node: ast.AST | None = None
    for part in scope.split("."):
        node = next((s for s in body if (isinstance(s, _DEFS) and s.name == part)
                     or (isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name) and s.target.id == part)
                     or (isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name)
                         and s.targets[0].id == part)), None)  # fmt: skip
        if node is None:
            return None
        body = node.body if isinstance(node, _DEFS) else []
    return node


def premise_digest(root: Path, path: str, scope: str) -> str | None:
    """The digest of the statement ``scope`` of module ``path``, or None when the file or the statement is not there."""
    try:
        node = _statement(ast.parse((root / path).read_text(encoding="utf-8")), scope)
    except (OSError, SyntaxError, ValueError):
        return None
    return None if node is None else _digest(node)


def _text(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _entry_problem(entry: object) -> str | None:
    """Why one entry of the registry is malformed, or None. Every field is required but ``callsites``, which the class
    ``caller-precondition`` requires and no other class may carry."""
    if not isinstance(entry, dict):
        return "an entry is not a table"
    unknown = sorted(set(entry) - _KEYS)
    if unknown:
        return f"unknown key {unknown[0]!r}"
    missing = sorted(_KEYS - {"callsites"} - set(entry))
    if missing:
        return f"missing key {missing[0]!r}"
    for key in ("path", "scope", "reason", "witness"):
        if not _text(entry[key]):
            return f"{key} is not a non-empty string"
    if not entry["witness"].isidentifier():
        return "witness is not the name of a function"
    for key in ("before", "after", "holder"):
        if not isinstance(entry[key], str) or not _HEX.fullmatch(entry[key]):
            return f"{key} is not 64 lower-case hex digits"
    if entry["class"] not in CLASSES:
        return f"class is none of {', '.join(CLASSES)}"
    if not isinstance(entry["premises"], list):
        return "premises is not an array"
    for premise in entry["premises"]:
        if not isinstance(premise, dict):
            return "a premise is not a table"
        shape = set(premise)
        if shape == {"path", "scope", "digest"}:
            if not (_text(premise["path"]) and _text(premise["scope"]) and isinstance(premise["digest"], str)
                    and _HEX.fullmatch(premise["digest"])):  # fmt: skip
                return "a premise has a path, a scope or a digest that is malformed"
        elif shape == {"dist", "version"}:
            if not (_text(premise["dist"]) and _text(premise["version"])):
                return "a premise names no distribution or no version"
        else:
            return "a premise is neither {path, scope, digest} nor {dist, version}"
    sites = entry.get("callsites")
    if (entry["class"] == "caller-precondition") != ("callsites" in entry):
        return "callsites is required by the class caller-precondition and by no other"
    if sites is not None:
        if not isinstance(sites, dict) or not sites:
            return "callsites is not a table of helpers"
        for helper, where in sites.items():
            if (not _text(helper) or not isinstance(where, list) or not where or not all(_text(w) for w in where)
                    or len(set(where)) != len(where)):  # fmt: skip
                return f"callsites of {helper!r} is not a list of distinct module:qualname"
    return None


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
    keys = [(e["path"], e["scope"], e["before"], e["after"]) for e in entries]
    if len(set(keys)) != len(keys):
        return [], "two entries share one identity"
    return entries, None


def _witness_problem(root: Path, names: list[str]) -> str | None:
    """Why the witness module cannot serve ``names`` (each a top-level function that asserts or raises), or None."""
    try:
        tree = ast.parse((root / WITNESSES).read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError) as err:
        return f"{WITNESSES}: {type(err).__name__}: {err}"
    defs = {s.name: s for s in tree.body if isinstance(s, ast.FunctionDef)}
    for name in names:
        if name not in defs:
            return f"witness {name!r} is no function of {WITNESSES}"
        if not any(isinstance(n, (ast.Assert, ast.Raise)) for n in ast.walk(defs[name])):
            return f"witness {name!r} asserts nothing"
    return None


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


def check_registry(root: Path, ids: list[tuple[str, str, str, str, str]]) -> Checked:
    """The static checks of the registry (S1 to S5): its form, that each entry is exactly one current mutant, that every
    digest and distribution it leans on is as recorded, that every call-site set is exact, and that every witness exists."""
    checked = Checked()
    entries, why = load_registry(root)
    if why is not None:
        checked.bad = why
        checked.lines.append(f"REGISTRY bad: {why}")
        return checked
    checked.total = len(entries)
    names = sorted({e["witness"] for e in entries})
    why = _witness_problem(root, names) if entries else None
    if why is not None:
        checked.bad = why
        checked.lines.append(f"REGISTRY bad: {why}")
        return checked
    index = {(p, s, b, a): n for n, (p, s, b, a, _) in enumerate(ids, 1)}
    for entry in entries:
        number = index.get((entry["path"], entry["scope"], entry["before"], entry["after"]))
        if number is None:
            checked.orphan += 1
            checked.lines.append(f"EQUIVALENT_ORPHAN {entry['path']} {entry['scope']} {entry['before'][:16]} {entry['after'][:16]}")
            continue
        checked.entries[number] = entry
        broken = [] if ids[number - 1][4] == entry["holder"] else ["holder"]
        for premise in entry["premises"]:
            if "dist" in premise:
                try:
                    current = importlib.metadata.version(premise["dist"])
                except importlib.metadata.PackageNotFoundError:
                    current = None
                if current != premise["version"]:
                    broken.append(f"{premise['dist']}=={premise['version']}")
            elif premise_digest(root, premise["path"], premise["scope"]) != premise["digest"]:
                broken.append(f"{premise['path']}:{premise['scope']}")
        for helper, where in entry.get("callsites", {}).items():
            if callers(root, helper) != sorted(where):
                broken.append(f"callsites {helper}")
        for what in broken:
            checked.drift += 1
            checked.lines.append(f"EQUIVALENT_DRIFT {number:03d} {what}")
    return checked


#: The child that runs witnesses: it loads the witness module by path, calls each named function and prints one line for each.
_WITNESS_LAUNCHER = """\
import importlib.util, sys
path = sys.argv.pop(1)
spec = importlib.util.spec_from_file_location("witnesses", path)
module = importlib.util.module_from_spec(spec)
sys.modules["witnesses"] = module
spec.loader.exec_module(module)
red = 0
for name in sys.argv[1:]:
    try:
        getattr(module, name)()
    except BaseException as err:
        red += 1
        print(f"WITNESS red {name}: {type(err).__name__}: {' '.join(str(err).split())[:300]}", flush=True)
    else:
        print(f"WITNESS ok {name}", flush=True)
sys.exit(1 if red else 0)
"""


def run_witnesses(root: Path, src: str, names: list[str], label: str) -> list[str]:
    """The witnesses ``names`` run in one process on the unmutated copy ``root`` with that copy's environment: a line
    ``WITNESS red <name>: <why>`` for each that is not green, and none for green ones. A witness with no verdict is red."""
    if not names:
        return []
    try:
        done = subprocess.run([sys.executable, "-c", _WITNESS_LAUNCHER, str(root / WITNESSES), *names], cwd=root, env=_env(src), capture_output=True,
                              encoding="utf-8", errors="replace", check=False, timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return [f"WITNESS red {name}: ran past {TIMEOUT_S} s in {label}" for name in names]
    said = {name: status for status, name in re.findall(r"^WITNESS (ok|red) (\w+)", done.stdout, re.M)}
    red = [line for line in done.stdout.splitlines() if line.startswith("WITNESS red ")]
    tail = " | ".join((done.stdout + done.stderr).splitlines()[-3:])
    red += [f"WITNESS red {name}: no verdict in {label} (status {done.returncode}) {tail}" for name in names if name not in said]
    return red


def _toml(text: str) -> str:
    if not text.isascii():
        raise ValueError("a registry text is ASCII")
    return json.dumps(text)


def entry_text(root: Path, ids: list[tuple[str, str, str, str, str]], number: int, *, klass: str, reason: str,
               premises: list[str], dists: list[str], helpers: list[str], witness: str) -> str:
    """The registry entry of mutant ``number``, every digest and every call-site set read from the code. ``premises`` are
    ``path:scope`` of the statements the reason leans on, ``dists`` the distributions, ``helpers`` the names whose callers
    the reason needs. Nothing generated is ever typed by hand."""
    path, scope, before, after, holder = ids[number - 1]
    lines = ["[[equivalent]]", f"path = {_toml(path)}", f"scope = {_toml(scope)}", f"before = {_toml(before)}",
             f"after = {_toml(after)}", f"holder = {_toml(holder)}", f"class = {_toml(klass)}", f"reason = {_toml(reason)}",
             "premises = ["]
    for spec in premises:
        where, _, name = spec.rpartition(":")
        digest = premise_digest(root, where, name)
        if digest is None:
            raise ValueError(f"premise {spec!r} is not in the code")
        lines.append(f"  {{ path = {_toml(where)}, scope = {_toml(name)}, digest = {_toml(digest)} }},")
    for dist in dists:
        try:
            version = importlib.metadata.version(dist)
        except importlib.metadata.PackageNotFoundError:
            raise ValueError(f"distribution {dist!r} is not installed") from None
        lines.append(f"  {{ dist = {_toml(dist)}, version = {_toml(version)} }},")
    lines.append("]")
    if helpers:
        lines.append("callsites = { " + ", ".join(
            f"{_toml(h)} = [{', '.join(_toml(c) for c in callers(root, h))}]" for h in helpers) + " }")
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
    bad = [i for i, (path, old, _) in enumerate(MUTANTS, 1) if (here / path).read_text(encoding="utf-8").count(old) != 1]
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

    def registry_line(witness_red: int) -> None:
        print("\n".join(checked.lines + [f"REGISTRY entries={checked.total} orphan={checked.orphan} drift={checked.drift} "
                                          f"witness_red={witness_red}"]), flush=True)

    if checked.failed:
        registry_line(0)
        return 2
    if args.mode == "anchors":
        red = run_witnesses(here, str(here / "src"), names, str(here))
        print("\n".join(red + [f"REGISTRY entries={checked.total} orphan={checked.orphan} drift={checked.drift} "
                              f"witness_red={len(red)}"]), flush=True)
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
    print(f"MUTANTS total={len(MUTANTS)} not_killed={not_killed} survived={survived} equivalent={len(equivalent)} "
          f"stale={len(stale)} error={error} timeout={timed_out} killed_memory={memory} invalid={invalid}", flush=True)
    return 1 if not_killed and not args.report else 0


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
