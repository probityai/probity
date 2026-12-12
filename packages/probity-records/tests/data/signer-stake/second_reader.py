"""A second reader of the signer_stake rule, written from docs/ai-passport-signer-stake.md and never from the verifier.

It reads the Passport as parsed JSON and the relying party's stake table as plain data (lists and dicts), and imports
nothing of the package, so a fault shared by the verifier's code and its tests cannot hide in both. The test
``test_an_independent_reader_that_never_imports_ai_passport_derives_the_same_stake_on_every_case`` checks that this file
imports nothing but the standard library and that it gives the verifier's value on every case.
"""

from __future__ import annotations

from typing import Any

BOUND = 2048
UNDETERMINED = "undetermined"


def _comparable(value: Any) -> bool:
    return type(value) is str and 1 <= len(value) <= BOUND


def _canon(ref: str, aliases: dict[str, list[str]]) -> str:
    for entity, others in aliases.items():
        if ref in others:
            return entity
    return ref


def _vendor(vendor: Any) -> str | None:
    """The comparable reference of a vendor object, or None when it names its party any other way."""
    if type(vendor) is dict and _comparable(vendor.get("entity")):
        return vendor["entity"]
    return None


def parties(passport: dict[str, Any]) -> tuple[list[str], bool, bool]:
    """(the comparable vendor references, whether some named party is not comparable, whether the subject's own vendor
    is comparable)."""
    context = passport["business_context"]
    found: list[str] = []
    hidden = False
    top = False
    if "vendor" in context:
        ref = _vendor(context["vendor"])
        if ref is None:
            hidden = True
        else:
            found.append(ref)
            top = True
    if "composition" in context:
        composition = context["composition"]
        entries = composition.get("entries") if type(composition) is dict else None
        if type(entries) is not list:
            hidden = True
        else:
            for entry in entries:
                if type(entry) is not dict:
                    hidden = True
                elif "vendor" in entry:
                    ref = _vendor(entry["vendor"])
                    if ref is None:
                        hidden = True
                    else:
                        found.append(ref)
    return found, hidden, top


def signer_stake(passport: dict[str, Any], signer: str | None, table: dict[str, Any] | None) -> str:
    """self, partner, none or undetermined for the signer whose entity the relying party configured as ``signer``."""
    if signer is None:
        return UNDETERMINED
    table = table or {}
    aliases = table.get("aliases", {})
    me = _canon(signer, aliases)
    refs, hidden, top = parties(passport)
    named = {_canon(ref, aliases) for ref in refs}
    own = {_canon(ref, aliases) for ref in table.get("own", [])}
    if me in own or me in named:
        return "self"
    if hidden:
        return UNDETERMINED
    for entity, others in table.get("partners", {}).items():
        group = {_canon(ref, aliases) for ref in others}
        if (_canon(entity, aliases) == me and group & named) or (me in group and _canon(entity, aliases) in named):
            return "partner"
    independent = {_canon(ref, aliases) for ref in table.get("independent", [])}
    host_known = passport.get("issuance_class") == "owned" or top
    if me in independent and host_known:
        return "none"
    return UNDETERMINED
