"""AI Passport v1: the stake of the party that signed a Passport in what it vouches for (signer_stake).

A Passport says what an AI asset is and who answers for it, and its issuer signs it. When that issuer built, sells or
hosts the subject, or is a commercial partner of a party that does, a relying party may want to know before it relies on
the signature. The ``stake`` step derives one of ``self``, ``partner`` and ``none`` (or ``undetermined``) from the
vendor references the signed Passport names and the relying party's own configuration, fixed before the Passport
arrived: the entity it binds to each issuer and its stake table. ``none`` is never read from the record.

One test per question the design asks about the code (docs/ai-passport-signer-stake.md). Every new name of the module is
reached inside a test body, so this file collects on a tree without the step and each test is red there on its own.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import itertools
import json
import re
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from probity_records import ai_passport as ap
from probity_records import passport_check as pc
from probity_records import refusal_codes
from probity_records.grants import micros

PACKAGE = Path(__file__).resolve().parents[1]
DATA = PACKAGE / "tests" / "data" / "signer-stake"
INTEROP = PACKAGE / "interop" / "servicenow-ai-passport"

ISS = "https://issuer.example.com"
NOW_TEXT = "2026-10-15T14:03:11Z"
NOW = micros(NOW_TEXT)
KEY = ec.generate_private_key(ec.SECP256R1())

SIGNER = "urn:example:org:signer"
VENDOR = "urn:example:org:vendor"
OTHER = "urn:example:org:other"

MISMATCH = "passport_signer_stake_mismatch"
UNKNOWN = "passport_signer_stake_value_unknown"
EXCEEDS = "passport_signer_stake_exceeds_policy"
UNDETERMINED_CODE = "passport_signer_stake_undetermined"
CODES = (MISMATCH, UNKNOWN, EXCEEDS, UNDETERMINED_CODE)
ABSENT = object()


def context(vendor: Any = ABSENT, composition: Any = ABSENT, declared: Any = ABSENT) -> dict[str, Any]:
    c: dict[str, Any] = {"accountable": [{"role": "manager", "principal": "bob"}]}
    if vendor is not ABSENT:
        c["vendor"] = vendor
    if composition is not ABSENT:
        c["composition"] = composition
    if declared is not ABSENT:
        c["signer_stake"] = declared
    return c


def entries(*vendors: Any) -> dict[str, Any]:
    """A composition whose entries name each vendor in turn (``ABSENT``: an entry with no vendor)."""
    out = []
    for at, vendor in enumerate(vendors):
        entry: dict[str, Any] = {"id": f"c{at}", "kind": "model"}
        if vendor is not ABSENT:
            entry["vendor"] = vendor
        out.append(entry)
    return {"entries": out}


def passport(*, issuance: Any = "owned", **ctx: Any) -> dict[str, Any]:
    b: dict[str, Any] = {
        "schema_version": "1", "subject": "alice", "subject_type": "agent", "issuer": ISS, "revision": 1,
        "valid_from": "2026-10-01T00:00:00Z", "valid_to": "2026-12-30T00:00:00Z",
        "status": {"revocation_check": {"uri": ISS + "/revocation?subject={subject}"}},
        "bindings": [], "business_context": context(**ctx),
    }  # fmt: skip
    if issuance is not ABSENT:
        b["issuance_class"] = issuance
    return b


def raw(p: dict[str, Any]) -> bytes:
    """The Passport signed by ``sign`` where it signs it; one ``sign`` refuses is signed by hand, as an attacker would."""
    try:
        return json.dumps(ap.sign(p, KEY, "k1", now_us=NOW)).encode()
    except ValueError:
        return _signed_by_hand(p)


def _signed_by_hand(p: dict[str, Any]) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from probity_records.core import canonical

    protected = ap._b64url(json.dumps({"alg": "ES256", "kid": "k1"}).encode())
    signing_input = protected.encode() + b"." + ap._b64url(canonical(p)).encode()
    r, s = decode_dss_signature(KEY.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    return json.dumps({**p, "signatures": [{"protected": protected,
                                            "signature": ap._b64url(r.to_bytes(32) + s.to_bytes(32))}]}).encode()


def table(own: Any = (), partners: Any = None, independent: Any = (), aliases: Any = None) -> Any:
    return ap.StakeTable(own=frozenset(own), partners={k: frozenset(v) for k, v in (partners or {}).items()},
                         independent=frozenset(independent),
                         aliases={k: frozenset(v) for k, v in (aliases or {}).items()})  # fmt: skip


def anchors(entity: str | None = SIGNER, stake: Any = ABSENT) -> Any:
    issuer = ap.IssuerAnchor(ISS, {"k1": ap.Key("k1", "ES256", KEY.public_key())}, entity=entity)
    return ap.Anchors({ISS: issuer}, stake=table() if stake is ABSENT else stake)


GOOD_BODY = {"subject": "alice", "revoked": False, "revoked_scopes": [], "min_required_revision": 1,
             "evaluated_at": NOW_TEXT, "state_version": 1}  # fmt: skip


def good() -> pc.Response:
    return pc.Response(status=200, body=json.dumps(GOOD_BODY).encode(), cache_control=(), age=(),
                       requested_at_us=NOW, received_at_us=NOW)  # fmt: skip


def verdict(p: dict[str, Any] | bytes, a: Any, **kw: Any) -> Any:
    return ap.verify(p if isinstance(p, bytes) else raw(p), anchors=a, now_us=NOW, revocation=good(), **kw)


def derived(p: dict[str, Any], a: Any) -> str:
    """The stake the verifier derives, from a verdict past the stake step (no bound, no declared value)."""
    v = verdict(p, a)
    assert (v.outcome, v.step) == ("accept", "revocation"), (v.outcome, v.step, v.why)
    return str(v.signer_stake)


def refused(v: Any, code: str) -> bool:
    return (v.outcome, v.step, v.why) == ("reject", "stake", code)


SELF_TABLE = {"own": (SIGNER,)}
PARTNER_TABLE = {"partners": {SIGNER: (VENDOR,)}}
NONE_TABLE = {"independent": (SIGNER,)}


# --- encoding-case ----------------------------------------------------------------------------------------------------

#: Spellings that a case fold, a Unicode normalization or a width fold would make equal to the plain one.
SPELLINGS = (
    "URN:EXAMPLE:ORG:VENDOR", "urn:example:org:Vendor", "urn:example:org:vendor\u0130",
    "urn:example:org:v\u0435ndor",  # Cyrillic e
    "urn:example:org:\uff56endor",  # fullwidth v
    "urn:example:org:vendor\u0301",  # r and a combining acute accent
    "urn:example:org:vendor\u200b",  # a zero-width space
)


def test_a_reference_entity_alias_or_declared_value_in_another_case_or_unicode_form_is_another_party() -> None:
    for spelling in SPELLINGS:
        # a vendor spelled otherwise is not the partner's vendor, and the partner is then not none
        p = passport(vendor={"entity": spelling})
        assert derived(p, anchors(stake=table(**PARTNER_TABLE))) == "undetermined", spelling
        # nor is it the signer itself
        assert derived(p, anchors(entity=VENDOR, stake=table())) == "undetermined", spelling
        # the issuer's entity spelled otherwise is not the table's own entity
        assert derived(passport(vendor={"entity": OTHER}), anchors(entity=spelling, stake=table(own=(VENDOR,)))) \
            == "undetermined", spelling
        # an alias spelled otherwise resolves to nothing
        a = anchors(stake=table(partners={SIGNER: (VENDOR,)}, aliases={VENDOR: (VENDOR + "-alt",)}))
        assert derived(passport(vendor={"entity": (VENDOR + "-alt").upper()}), a) == "undetermined"
    for value in ("Self", "SELF", "None", "PARTNER", "\uff53\uff45\uff4c\uff46", "s\u0435lf", "self\u200b", "nOne"):
        v = verdict(passport(vendor={"entity": VENDOR}, declared={"value": value}), anchors(stake=table(**SELF_TABLE)))
        assert refused(v, UNKNOWN), value
        assert v.signer_stake == "self"


# --- whitespace-separators --------------------------------------------------------------------------------------------


def test_whitespace_added_to_a_reference_or_declared_value_never_matches_and_never_derives_none() -> None:
    for pad in (" ", "\t", "\n", "\u00a0", "\u3000"):
        for spelling in (pad + VENDOR, VENDOR + pad, VENDOR.replace(":", ":" + pad, 1)):
            p = passport(vendor={"entity": spelling})
            assert derived(p, anchors(stake=table(**PARTNER_TABLE))) == "undetermined", repr(spelling)
            assert derived(p, anchors(entity=VENDOR, stake=table())) == "undetermined", repr(spelling)
            # padded on the table's side, the reference is still another one
            assert derived(passport(vendor={"entity": VENDOR}),
                           anchors(stake=table(partners={SIGNER: (spelling,)}))) == "undetermined", repr(spelling)
        for value in (pad + "none", "none" + pad, "self" + pad, pad + "partner"):
            v = verdict(passport(vendor={"entity": VENDOR}), anchors(stake=table(**NONE_TABLE)))
            assert v.signer_stake == "none"
            v = verdict(passport(vendor={"entity": VENDOR}, declared={"value": value}),
                        anchors(stake=table(**NONE_TABLE)))  # fmt: skip
            assert refused(v, UNKNOWN), repr(value)


# --- order-duplicates -------------------------------------------------------------------------------------------------


def test_composition_vendors_in_any_order_or_repeated_give_one_stake_and_the_strongest_stake_wins() -> None:
    a = anchors(stake=table(partners={SIGNER: (VENDOR,)}, independent=()))
    named = ({"entity": OTHER}, {"entity": VENDOR}, {"entity": SIGNER}, ABSENT)
    for order in itertools.permutations(named):
        assert derived(passport(composition=entries(*order)), a) == "self", order
    for order in itertools.permutations(({"entity": OTHER}, {"entity": VENDOR}, ABSENT)):
        assert derived(passport(composition=entries(*order)), a) == "partner", order
    # the subject's vendor and a component's, in either place
    assert derived(passport(vendor={"entity": OTHER}, composition=entries({"entity": SIGNER})), a) == "self"
    assert derived(passport(vendor={"entity": SIGNER}, composition=entries({"entity": OTHER})), a) == "self"
    # repeated: the same vendor many times is one party, and the stake is unchanged
    for times in (1, 2, 7):
        assert derived(passport(composition=entries(*[{"entity": VENDOR}] * times)), a) == "partner"
        assert derived(passport(vendor={"entity": VENDOR}, composition=entries(*[{"entity": VENDOR}] * times)),
                       a) == "partner"  # fmt: skip
    # one name-only vendor anywhere, before or after, leaves partner undetermined and self standing
    for order in itertools.permutations(({"entity": VENDOR}, {"name": "Vendor Inc"})):
        assert derived(passport(composition=entries(*order)), a) == "undetermined"
    for order in itertools.permutations(({"entity": SIGNER}, {"name": "Vendor Inc"})):
        assert derived(passport(composition=entries(*order)), a) == "self"


# --- limits-integer-time ----------------------------------------------------------------------------------------------


def test_references_at_and_over_the_2048_character_bound_and_a_large_composition() -> None:
    at = "u" * 2048
    over = "u" * 2049
    # at the bound a reference compares; one over it is no reference the verifier compares
    assert derived(passport(vendor={"entity": at}), anchors(entity=at, stake=table())) == "self"
    assert derived(passport(vendor={"entity": at}), anchors(stake=table(partners={SIGNER: (at,)}))) == "partner"
    assert derived(passport(vendor={"entity": over}), anchors(stake=table(**PARTNER_TABLE))) == "undetermined"
    assert derived(passport(vendor={"entity": over}), anchors(stake=table(**NONE_TABLE))) == "undetermined"
    # the configuration holds no reference over the bound, and no empty one
    for bad in (over, ""):
        with pytest.raises(ap.AnchorsInvalid):
            anchors(entity=bad)
        for kw in ({"own": (bad,)}, {"independent": (bad,)}, {"partners": {SIGNER: (bad,)}},
                   {"partners": {bad: (VENDOR,)}}, {"aliases": {VENDOR: (bad,)}}, {"aliases": {bad: (VENDOR,)}}):
            with pytest.raises(ap.AnchorsInvalid):
                table(**kw)
    # many entries, the deciding one last
    many = entries(*[{"entity": f"urn:example:org:c{i}"} for i in range(4000)])["entries"]
    a = anchors(stake=table(independent=(SIGNER,)))
    assert derived(passport(composition={"entries": many}), a) == "none"
    last = {"id": "last", "kind": "model"}
    assert derived(passport(composition={"entries": [*many, {**last, "vendor": {"entity": SIGNER}}]}), a) == "self"
    assert derived(passport(composition={"entries": [*many, {**last, "vendor": {"name": "x"}}]}), a) == "undetermined"


# --- second-reader ----------------------------------------------------------------------------------------------------


def _second_reader() -> ModuleType:
    path = DATA / "second_reader.py"
    spec = importlib.util.spec_from_file_location("signer_stake_second_reader", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _stdlib_only(path: Path) -> list[str]:
    imported = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            imported += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or "")
    return [name for name in imported if name not in ("__future__", "typing")]


#: Tables as plain data, for both readers.
TABLES: dict[str, dict[str, Any] | None] = {
    "none": None,
    "empty": {},
    "own": {"own": [SIGNER]},
    "own-by-alias": {"own": ["urn:example:org:signer-alt"], "aliases": {SIGNER: ["urn:example:org:signer-alt"]}},
    "partner": {"partners": {SIGNER: [VENDOR]}},
    "partner-reversed": {"partners": {VENDOR: [SIGNER]}},
    "partner-by-alias": {"partners": {SIGNER: [VENDOR]}, "aliases": {VENDOR: ["urn:example:org:vendor-alt"]}},
    "independent": {"independent": [SIGNER]},
    "independent-and-partner-of-other": {"independent": [SIGNER], "partners": {OTHER: [VENDOR]}},
}
SIGNERS = (SIGNER, VENDOR, "urn:example:org:signer-alt", OTHER, None)
VENDORS: tuple[Any, ...] = (ABSENT, {"entity": VENDOR}, {"entity": SIGNER}, {"entity": OTHER},
                            {"entity": "urn:example:org:vendor-alt"}, {"name": "Vendor"}, {"entity": ""}, {},
                            "urn:example:org:vendor", None, [VENDOR], {"entity": 7}, {"entity": "u" * 2049})  # fmt: skip
COMPOSITIONS: tuple[Any, ...] = (ABSENT, entries({"entity": OTHER}), entries({"entity": SIGNER}, ABSENT),
                                 entries({"name": "x"}), {"entries": "x"}, {}, [], {"entries": [5]})  # fmt: skip
ISSUANCES: tuple[Any, ...] = ("owned", "proxy", ABSENT)


def _stake_table(data: dict[str, Any] | None) -> Any:
    if data is None:
        return None
    return table(own=data.get("own", ()), partners=data.get("partners"), independent=data.get("independent", ()),
                 aliases=data.get("aliases"))  # fmt: skip


def test_an_independent_reader_that_never_imports_ai_passport_derives_the_same_stake_on_every_case() -> None:
    assert _stdlib_only(DATA / "second_reader.py") == []
    second = _second_reader()
    seen: set[str] = set()
    cases = 0
    configured = {(name, signer): anchors(entity=signer, stake=_stake_table(data))
                  for (name, data), signer in itertools.product(TABLES.items(), SIGNERS)}  # fmt: skip
    for vendor, composition, issuance in itertools.product(VENDORS, COMPOSITIONS, ISSUANCES):
        p = passport(vendor=vendor, composition=composition, issuance=issuance)
        signed, parsed = raw(p), json.loads(json.dumps(p))
        for (name, signer), a in configured.items():
            v = verdict(signed, a)
            assert (v.outcome, v.step) == ("accept", "revocation"), v.why
            theirs = second.signer_stake(parsed, signer, TABLES[name])
            assert v.signer_stake == theirs, (name, signer, vendor, composition, issuance)
            seen.add(theirs)
            cases += 1
    assert seen == {"self", "partner", "none", "undetermined"}
    assert cases == len(TABLES) * len(SIGNERS) * len(VENDORS) * len(COMPOSITIONS) * len(ISSUANCES)


# --- dependency-failure -----------------------------------------------------------------------------------------------


def test_no_partial_or_unknown_stake_table_or_a_name_only_vendor_is_undetermined_never_none() -> None:
    p = passport(vendor={"entity": VENDOR})
    # no table, an empty one, a partial one that does not list the signer, an issuer with no entity, an entity no
    # table lists: none of them is none
    for a in (anchors(stake=None), anchors(stake=table()), anchors(stake=table(partners={OTHER: (VENDOR,)})),
              anchors(stake=table(own=(OTHER,), independent=("urn:example:org:third",))),
              anchors(entity=None, stake=table(**NONE_TABLE)), anchors(entity=OTHER, stake=table(**NONE_TABLE))):
        assert derived(p, a) == "undetermined"
        assert refused(verdict(p, a, max_signer_stake="partner"), UNDETERMINED_CODE)
    # the configuration of an issuer from before this step is the same configuration, and it derives nothing
    plain = ap.Anchors({ISS: ap.IssuerAnchor(ISS, {"k1": ap.Key("k1", "ES256", KEY.public_key())})})
    assert derived(p, plain) == "undetermined"
    # a vendor named only by a name, or by anything that is not a reference, keeps an independent signer from none
    for vendor in ({"name": "Vendor Inc"}, {"entity": "", "name": "Vendor"}, {"entity": 7}, {"entity": None}, {},
                   "Vendor Inc", [VENDOR], None, 3):
        assert derived(passport(vendor=vendor), anchors(stake=table(**NONE_TABLE))) == "undetermined", vendor
    for composition in ({"entries": [{"kind": "model", "vendor": {"name": "x"}}]}, {"entries": "x"}, {"entries": None},
                        {}, "x", [], {"entries": [7]}):
        assert derived(passport(vendor={"entity": VENDOR}, composition=composition),
                       anchors(stake=table(**NONE_TABLE))) == "undetermined", composition  # fmt: skip
    # a host nobody named: proxy, or no issuance class, with no comparable vendor of the subject
    for issuance in ("proxy", ABSENT, None):
        assert derived(passport(issuance=issuance), anchors(stake=table(**NONE_TABLE))) == "undetermined", issuance
        assert derived(passport(issuance=issuance, composition=entries({"entity": OTHER})),
                       anchors(stake=table(**NONE_TABLE))) == "undetermined", issuance  # fmt: skip
        assert derived(passport(issuance=issuance, vendor={"entity": OTHER}),
                       anchors(stake=table(**NONE_TABLE))) == "none", issuance  # fmt: skip
    assert derived(passport(issuance="owned"), anchors(stake=table(**NONE_TABLE))) == "none"
    # a configuration of the wrong type is refused when it is built, never read at decision time
    issuer = ap.IssuerAnchor(ISS, {"k1": ap.Key("k1", "ES256", KEY.public_key())})
    for stake in ({"own": [SIGNER]}, "self", [SIGNER]):
        with pytest.raises(ap.AnchorsInvalid):
            ap.Anchors({ISS: issuer}, stake=stake)
    for kw in ({"own": [SIGNER]}, {"own": {SIGNER}}, {"independent": (SIGNER,)}, {"partners": {SIGNER: [VENDOR]}},
               {"partners": [(SIGNER, VENDOR)]}, {"aliases": {SIGNER: SIGNER + "-alt"}}, {"own": frozenset({7})}):
        with pytest.raises(ap.AnchorsInvalid):
            ap.StakeTable(**kw)
    for entity in (7, b"x", ["x"]):
        with pytest.raises(ap.AnchorsInvalid):
            ap.Anchors({ISS: ap.IssuerAnchor(ISS, {"k1": ap.Key("k1", "ES256", KEY.public_key())}, entity=entity)})


# --- real-corpus-census -----------------------------------------------------------------------------------------------


def _adapter() -> ModuleType:
    spec = importlib.util.spec_from_file_location("servicenow_adapter_stake", INTEROP / "adapter.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_servicenow_conformance_vectors_and_every_existing_passport_case_keep_their_verdicts() -> None:
    assert ap.STEPS == ("signature", "members", "stake", "validity", "bindings", "parent", "status", "revocation")
    suite = json.loads((INTEROP / "passport-verification.json").read_bytes())
    jwks = json.loads((INTEROP / "jwks.json").read_bytes())
    adapter = _adapter()
    census: dict[str, int] = {}
    for vector in suite["vectors"]:
        msg = {"role": "verifier", "id": vector["id"], "jwks": jwks, "issuer": suite["issuer"], "input": vector["input"]}
        out = adapter.verify_case(msg)
        assert (out["outcome"], out["step"]) == (vector["expected"]["outcome"], vector["expected"]["step"]), out["why"]
        # the same case under a configuration that names the issuer's entity and a stake table, with no bound: the
        # verdict is the suite's, and the stake is reported on every verdict that reached the step
        base = adapter.anchors_of(msg)
        for label, entity, stake in (("vendor", "urn:example:org:vendor-88", table()),
                                     ("independent", SIGNER, table(independent=(SIGNER,))),
                                     ("unlisted", SIGNER, table())):
            issuers = {name: ap.IssuerAnchor(a.issuer, a.keys, a.responders, a.grants, entity=entity)
                       for name, a in base.issuers.items()}  # fmt: skip
            inp = vector["input"]
            raw_bytes = (inp["passport_text"].encode("utf-8", "surrogatepass") if "passport_text" in inp
                         else json.dumps(inp["passport"]).encode("utf-8"))  # fmt: skip
            presenter = None
            if inp.get("presenter"):
                q = inp["presenter"]
                presenter = ap.Presenter(q["authority"], q["identifier"], q.get("authenticated", True),
                                         q.get("resolved_by", "authentication"), q.get("tenant"))  # fmt: skip
            now = micros(inp["now"])
            higher = {name: adapter.received_of(answer, now)
                      for name, answer in (inp.get("higher_ranked_answers") or {}).items()}  # fmt: skip
            v = ap.verify(raw_bytes, anchors=ap.Anchors(issuers, base.rank, stake=stake), now_us=now,
                          revocation=adapter.received_of(inp["revocation"], now), presenter=presenter,
                          higher_ranked=higher,
                          refetched=bool(inp.get("refetched") or inp.get("fetched_by_presenter_identity")))  # fmt: skip
            assert (v.outcome, v.step) == (vector["expected"]["outcome"], vector["expected"]["step"]), (label, v.why)
            if v.step in ("signature", "members"):
                assert v.signer_stake is None
            else:
                key = f"{label}:{v.signer_stake}"
                census[key] = census.get(key, 0) + 1
    # 55 of the 81 vectors reach the stake step (the rest are refused at signature or members), and each of them names
    # urn:example:org:vendor-88 by reference: self when the issuer is that party, none when the table lists the issuer
    # as independent, and undetermined for an issuer the table does not list
    assert census == {"vendor:self": 55, "independent:none": 55, "unlisted:undetermined": 55}, census


# --- x-stake-from-record ----------------------------------------------------------------------------------------------

#: What a signer controls in the record it signs, each a change of a Passport that names VENDOR as its vendor.
RECORD_MOVES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("vendor removed", {"vendor": ABSENT}),
    ("vendor by name", {"vendor": {"name": "Vendor"}}),
    ("vendor another reference", {"vendor": {"entity": OTHER}}),
    ("vendor the issuer url", {"vendor": {"entity": ISS}}),
    ("vendor null", {"vendor": None}),
    ("composition empty", {"composition": {"entries": []}}),
    ("composition complete", {"composition": {"entries": [], "complete": ["model"]}}),
    ("proxy", {"issuance": "proxy"}),
    ("no issuance class", {"issuance": ABSENT}),
    ("declared none", {"declared": {"value": "none"}}),
    ("declared none, other members", {"declared": {"value": "none", "independent": True}}),
)


def _moved(move: dict[str, Any]) -> dict[str, Any]:
    kw: dict[str, Any] = {"vendor": {"entity": VENDOR}}
    kw.update(move)
    return passport(**kw)


def test_no_member_of_the_passport_can_make_the_signer_none_or_lower_its_stake() -> None:
    configurations = {
        "own": anchors(stake=table(own=(SIGNER,))),
        "partner": anchors(stake=table(partners={SIGNER: (VENDOR,)})),
        "unlisted": anchors(stake=table()),
        "no table": anchors(stake=None),
    }
    for label, a in configurations.items():
        before = derived(_moved({}), a)
        for what, move in RECORD_MOVES:
            v = verdict(_moved(move), a)
            if v.outcome == "reject":
                assert v.step == "stake" and v.why == MISMATCH, (label, what, v.why)
            assert v.signer_stake != "none", (label, what)
            if before == "self":
                assert v.signer_stake == "self", (label, what)
        # members the verifier does not read are ignored, at the top level or anywhere else, and never lower it
        for extra in ({"signer_stake": "none"}, {"signer_stake": {"value": "none"}}, {"independent": True}):
            p = _moved({})
            p.update(extra)
            assert derived(p, a) == before, (label, extra)
    # a vendor the record names as independent does not make its signer independent
    a = anchors(stake=table(partners={SIGNER: (VENDOR,)}, independent=(OTHER,)))
    assert derived(passport(vendor={"entity": OTHER}), a) == "undetermined"
    assert derived(passport(vendor={"entity": VENDOR}, composition=entries({"entity": OTHER})), a) == "partner"


# --- x-same-party-other-reference -------------------------------------------------------------------------------------


def test_an_alias_or_second_reference_of_a_vendor_or_partner_never_passes_as_independent() -> None:
    alt_v, alt_s = VENDOR + "-alt", SIGNER + "-alt"
    a = anchors(stake=table(partners={SIGNER: (VENDOR,)}, aliases={VENDOR: (alt_v,), SIGNER: (alt_s,)}))
    assert derived(passport(vendor={"entity": alt_v}), a) == "partner"
    assert derived(passport(vendor={"entity": alt_s}), a) == "self"
    # the issuer configured under an alias of its entity is that entity
    assert derived(passport(vendor={"entity": VENDOR}),
                   anchors(entity=alt_s, stake=table(partners={SIGNER: (VENDOR,)}, aliases={SIGNER: (alt_s,)}))) \
        == "partner"
    assert derived(passport(vendor={"entity": OTHER}),
                   anchors(entity=alt_s, stake=table(own=(SIGNER,), aliases={SIGNER: (alt_s,)}))) == "self"
    # a partnership listed from the other side is the same partnership
    assert derived(passport(vendor={"entity": VENDOR}), anchors(stake=table(partners={VENDOR: (SIGNER,)}))) == "partner"
    assert derived(passport(vendor={"entity": alt_v}),
                   anchors(stake=table(partners={alt_v: (alt_s,)}, aliases={VENDOR: (alt_v,), SIGNER: (alt_s,)}))) \
        == "partner"
    # a table that would let one party be independent under one reference and staked under another is refused
    invalid = (
        {"own": (SIGNER,), "independent": (SIGNER,)},
        {"partners": {SIGNER: (VENDOR,)}, "independent": (SIGNER,)},
        {"partners": {VENDOR: (SIGNER,)}, "independent": (SIGNER,)},
        {"independent": (SIGNER,), "aliases": {VENDOR: (SIGNER,)}},
        {"independent": (alt_s,), "own": (SIGNER,), "aliases": {SIGNER: (alt_s,)}},
        {"independent": (SIGNER,), "partners": {alt_s: (VENDOR,)}, "aliases": {SIGNER: (alt_s,)}},
        {"independent": (SIGNER,), "partners": {VENDOR: (alt_s,)}, "aliases": {SIGNER: (alt_s,)}},
        {"aliases": {VENDOR: (alt_v,), OTHER: (alt_v,)}},
        {"aliases": {VENDOR: (alt_v,), alt_v: (OTHER,)}},
        {"aliases": {VENDOR: (VENDOR,)}},
    )
    for kw in invalid:
        with pytest.raises(ap.AnchorsInvalid):
            table(**kw)
    # an alias is the only equivalence: a prefix, a suffix or an issuer URL is another party
    a = anchors(stake=table(independent=(SIGNER,), aliases={SIGNER: (alt_s,)}))
    for vendor in (SIGNER + ":sub", SIGNER[:-1], ISS, alt_s.upper()):
        assert derived(passport(vendor={"entity": vendor}), a) == "none", vendor
    assert derived(passport(vendor={"entity": alt_s}), a) == "self"


# --- x-declared-versus-derived ----------------------------------------------------------------------------------------

#: Table and vendor giving each derived stake.
DERIVING: dict[str, tuple[Any, Any]] = {
    "self": ({"own": (SIGNER,)}, {"entity": VENDOR}),
    "partner": ({"partners": {SIGNER: (VENDOR,)}}, {"entity": VENDOR}),
    "none": ({"independent": (SIGNER,)}, {"entity": VENDOR}),
    "undetermined": ({}, {"entity": VENDOR}),
}


def test_a_declared_signer_stake_other_than_the_derived_one_is_rejected_with_its_code() -> None:
    for stake, (kw, vendor) in DERIVING.items():
        a = anchors(stake=table(**kw))
        assert derived(passport(vendor=vendor), a) == stake
        for value in ("self", "partner", "none"):
            v = verdict(passport(vendor=vendor, declared={"value": value}), a)
            assert v.signer_stake == stake
            if value == stake:
                assert (v.outcome, v.step) == ("accept", "revocation"), (stake, value)
            else:
                assert refused(v, MISMATCH), (stake, value, v.why)
        for declared in ({"value": "undetermined"}, {"value": ""}, {"value": None}, {"value": 1}, {"value": ["none"]},
                         {"value": {"value": "none"}}, {}, {"values": "none"}, "none", "self", None, ["none"], 0, True):
            assert refused(verdict(passport(vendor=vendor, declared=declared), a), UNKNOWN), (stake, declared)
    # an issuer cannot sign a declared value that every verifier refuses, and can sign one that some derive
    with pytest.raises(ValueError, match="signer_stake"):
        ap.sign(passport(declared={"value": "independent"}), KEY, "k1", now_us=NOW)
    assert ap.sign(passport(declared={"value": "none"}), KEY, "k1", now_us=NOW)
    for code in CODES:
        entry = refusal_codes.lookup(code)
        assert entry.check == "passport.stake", code


# --- x-policy-bound ---------------------------------------------------------------------------------------------------


def test_a_bound_denies_each_stronger_stake_and_undetermined_with_its_own_code() -> None:
    allowed = {None: {"self", "partner", "none", "undetermined"}, "partner": {"partner", "none"}, "none": {"none"}}
    for stake, (kw, vendor) in DERIVING.items():
        a = anchors(stake=table(**kw))
        for bound, admits in allowed.items():
            v = verdict(passport(vendor=vendor), a, max_signer_stake=bound)
            assert v.signer_stake == stake
            if stake in admits:
                assert (v.outcome, v.step) == ("accept", "revocation"), (stake, bound)
            elif stake == "undetermined":
                assert refused(v, UNDETERMINED_CODE), (stake, bound, v.why)
            else:
                assert refused(v, EXCEEDS), (stake, bound, v.why)
    # the declared value is judged first: a mismatch under a bound reports the mismatch
    a = anchors(stake=table(own=(SIGNER,)))
    assert refused(verdict(passport(vendor={"entity": VENDOR}, declared={"value": "none"}), a, max_signer_stake="none"),
                   MISMATCH)  # fmt: skip
    # a bound the rule does not define is a caller's error, raised before anything is read
    for bound in ("self", "undetermined", "None", "NONE", "", 0, False, ["none"], {"none"}):
        with pytest.raises(TypeError):
            verdict(passport(vendor={"entity": VENDOR}), a, max_signer_stake=bound)


# --- x-vocabulary-drift -----------------------------------------------------------------------------------------------


def test_the_closed_value_set_equals_the_term_at_the_vectors_commit_that_landed_it() -> None:
    copied = json.loads((DATA / "vocabulary-term.json").read_text(encoding="utf-8"))
    assert re.fullmatch(r"[0-9a-f]{40}", copied["commit"])
    assert re.fullmatch(r"[0-9a-f]{64}", copied["vocabulary_sha256"])
    assert copied["repository"] == "https://github.com/probityai/agent-evidence-vectors"
    assert copied["path"] == "packages/vocabulary/vocabulary.yaml"
    assert copied["section"] == "principal_identity"
    term = copied["term"]
    assert copied["name"] == "signer_stake"
    assert frozenset(term["values"]) == ap.SIGNER_STAKES
    # the term lists its values strongest first, the order the rule compares them in
    assert tuple(term["values"]) == tuple(sorted(ap.SIGNER_STAKES, key=ap.stake_strength, reverse=True))
    assert set(term["value_definitions"]) == set(term["values"])
    assert term["status"] == "proposed" and term["criticality"] == "critical"
    # the copy carries the digest of its own block, so an edit of the copy is not a copy
    block = json.dumps(term, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    assert hashlib.sha256(block).hexdigest() == copied["term_sha256"]
