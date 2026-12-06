"""The facts each entry of ``mutate_ai_passport.equivalent.toml`` leans on, as functions that assert them.

An entry says that no input at the package's public boundary tells a mutant from the original. Its reason rests on facts
about the code around the mutation: what a parser can hand over, what a standard-library call returns for every input,
what a guard upstream already refused. Each function here asserts those facts, on the code it is run against. The mutation
harness runs them before any mutant, in each worker's unmutated copy with that copy's environment, so a fact that holds in
the checkout and fails where the mutants run stops the run. They are never part of the tests the mutants are run against.

The harness loads this module in a child process, calls each witness an entry names and reads one line ``WITNESS ok NAME`` or
``WITNESS red NAME: why`` for each; a witness is red for any exception.
"""

from __future__ import annotations

import ast
import inspect
import itertools
import json
import re
import sys
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from probity_records import ai_passport as ap
from probity_records import ai_passport_responder as ar
from probity_records import core, grants, passport_check

_ISSUER = "https://issuer.example.com"


def w013_a_non_string_typ_never_spells_a_typ() -> None:
    """Every JSON value that is not a string spells, through ``str``, a word that starts outside a and j."""
    assert all(word[0] in "aj" for word in ap.TYPS), ap.TYPS
    nested: object = 0
    for _ in range(64):
        nested = [nested]
    values: list[object] = [0, -1, 2**53 - 1, -(2**53 - 1), 1.5, -0.0, 1e308, True, False, [], {}, ["jose"], {"jose": 1}, nested]
    for value in values:
        assert core.ascii_lower(str(value)) not in ap.TYPS, value


def _refused(size: int, limit: int) -> bool:
    """Whether jcs-admit alone (no check of ours before it) refuses a JSON string of ``size`` bytes under ``limit``."""
    raw = b'"' + b"x" * (size - 2) + b'"'
    assert len(raw) == size
    try:
        core.admitted_loads(raw, max_bytes=limit)
    except core.JsonRefused:
        return True
    return False


def w030_the_parser_refuses_one_byte_over_its_bound_on_its_own() -> None:
    for limit in (1 << 20, 4096):
        assert not _refused(limit, limit), limit
        assert _refused(limit + 1, limit), limit


def w031_the_parser_refuses_every_length_over_its_bound_on_its_own() -> None:
    for limit in (1 << 20, 4096):
        for extra in (1, 2, 255, 4096, limit):
            assert _refused(limit + extra, limit), (limit, extra)


def w063_an_exact_int_is_an_int() -> None:
    for value in (True, False, 0, 1, -1, 2**53 - 1, 2**53, 1.0, "1", None):
        assert not core.exact_int(value) or isinstance(value, int), value
    assert not core.exact_int(True)


def w064_no_instant_the_grammar_admits_overflows() -> None:
    for text in ("0001-01-01T00:00:00+23:59", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999-23:59",
                 "9999-12-31T23:59:59.999999Z", "0001-01-01T00:00:00.000001+23:59", "9999-12-31T23:59:59Z"):
        assert isinstance(grants.micros(text), int), text
    for value in ("0000-01-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z", "2026-01-01T24:00:00Z",
                 "2026-01-01T00:00:00+24:00", "2026-01-01", "x", 5, None):
        try:
            grants.micros(value)
        except ValueError:
            continue
        raise AssertionError(f"{value!r} read as an instant")


def w117_an_absent_answer_is_never_an_unresolved_identity() -> None:
    def observation(received: Any) -> passport_check.Observation:
        return passport_check.Observation(
            asked={"authority": "https://idp.example.net", "identifier": "alice@idp"}, held=None, answered_by=_ISSUER,
            received=received, applied=None, decided_at_us=1_000_000, reused=False, irreversible=False)

    assert passport_check.decide(observation(passport_check.Unanswered("unreachable"))).code == "passport_check_unanswered"
    assert passport_check.decide(observation(None)).code == "passport_check_observation_invalid"


def w145_an_unresolved_identity_is_read_from_an_object() -> None:
    constant = "passport_check_identity_unresolved"
    tree = ast.parse(inspect.getsource(passport_check))
    assert sum(1 for node in ast.walk(tree) if isinstance(node, ast.Constant) and node.value == constant) == 1
    for body in (b"[]", b"1", b'"x"', b"null", b"true"):
        assert passport_check.answer_of(body) is None, body


_ANSWER: dict[str, Any] = {"subject": None, "revoked": True, "revoked_scopes": [], "min_required_revision": 0, "state_version": 0,
           "evaluated_at": "2026-11-01T00:00:00Z", "reason": "unresolved_identity"}


def w148_an_answer_holds_a_boolean_revoked() -> None:
    assert passport_check.answer_of(json.dumps(_ANSWER).encode()) is not None
    not_booleans: tuple[object, ...] = (1, 0, "true", "", None, [], [True], {})
    for revoked in not_booleans:
        assert passport_check.answer_of(json.dumps({**_ANSWER, "revoked": revoked}).encode()) is None, revoked


def w157_a_query_of_nothing_is_no_subject_query() -> None:
    assert "".partition("=") == ("", "", "")
    for subject in ("a", "{subject}", "alice&x=1"):
        assert ap._subject_query("", subject) is False, subject


def w171_a_passport_subject_is_never_empty() -> None:
    assert ap._bounded("") is False and ap._text("") is False
    assert ap.percent_decoded("") == ""
    why = ap.members_of({"schema_version": ap.SCHEMA_VERSION, "subject": ""})
    assert why is not None and why.startswith("subject is not a non-empty string"), why


_HOSTS = ("a", ".", ":", "@", "/", "?", "#", "\t", "[", "0")


def w182_a_path_after_an_authority_is_empty_or_rooted() -> None:
    seen = 0
    for width in range(6):
        for parts in itertools.product(_HOSTS, repeat=width):
            url = "https://" + "".join(parts)
            if ap._origin(url) is None:
                continue
            seen += 1
            path = urlsplit(url).path
            assert path == "" or path.startswith("/"), url
    assert seen > 100, seen


def w187_the_ascii_flags_change_no_segment() -> None:
    plain = ap._SEGMENT
    flagged = re.compile(plain.pattern, re.ASCII | re.IGNORECASE)
    for code in range(sys.maxunicode + 1):
        char = chr(code)
        assert bool(plain.fullmatch(char)) == bool(flagged.fullmatch(char)), hex(code)


_URL = ("a", "?", "#", "/", "\t", "\n", ":", "=")


def w193_a_query_implies_a_question_mark() -> None:
    for width in range(6):
        for parts in itertools.product(_URL, repeat=width):
            for head in ("", "https://h"):
                url = head + "".join(parts)
                assert not urlsplit(url).query or "?" in url, repr(url)


def w274_an_empty_query_has_no_parameter() -> None:
    assert ar.parameters("") is None
    assert ap.percent_decoded("") == ""


def w276_a_parameter_with_no_equals_sign_has_no_value() -> None:
    assert ap.percent_decoded("") == ""
    for query in ("subject", "a=b&c", "a=b&", "&a=b"):
        assert ar.parameters(query) is None, query
    assert ar.parameters("subject=alice") == {"subject": "alice"}


def w305_nothing_is_all_of_an_empty_list() -> None:
    assert all([]) is True


def w315_an_unresolvable_parent_is_not_a_string() -> None:
    assert type(ar.UNRESOLVABLE) is object
    assert not isinstance(ar.UNRESOLVABLE, str)


def witnesses() -> dict[str, Callable[[], None]]:
    """Every witness of this module, by name."""
    return {name: fn for name, fn in globals().items() if re.fullmatch(r"w\d{3}_\w+", name) and callable(fn)}
