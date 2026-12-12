"""The shared SD-JWT parser (RFC 9901): spellings, separators, duplicates, and a second reader on every case.

The modules under test are imported inside each test, so on a tree without them every test fails on its own.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

DATA = Path(__file__).resolve().parent / "data" / "agent-credential"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"agent_credential_{name}", DATA / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


GEN = _load("generate")
SECOND = _load("second_reader")
PUBLISHED = json.loads((DATA / "published-vectors.json").read_text(encoding="utf-8"))


def _sd():  # type: ignore[no-untyped-def]
    from agent_evidence_verify import sd_jwt
    return sd_jwt


def _verdict(text: str, plain: frozenset[str] = frozenset()) -> tuple[str, Any]:
    """What the package decides about one presentation's digests: ("accept", (digests, sd_hash)) or ("refuse", code)."""
    sd_jwt = _sd()
    try:
        p = sd_jwt.parse(text)
        sd_jwt.process(p.issuer_jwt.payload, p.disclosures, plain)
    except sd_jwt.SdJwtError as exc:
        return "refuse", exc.code
    return "accept", (sorted(d.digest for d in p.disclosures), sd_jwt.sd_hash(p))


def _refused(text: str, plain: frozenset[str] = frozenset()) -> str:
    verdict, code = _verdict(text, plain)
    assert verdict == "refuse", f"accepted: {text[:60]}"
    return str(code)


def _swap_disclosure(text: str, old: str, new: str) -> str:
    assert old in text
    return text.replace("~" + old + "~", "~" + new + "~", 1)


def _variants(disclosure: str) -> list[str]:
    raw = base64.urlsafe_b64decode(disclosure + "=" * (-len(disclosure) % 4))
    padded = base64.urlsafe_b64encode(raw).decode()
    standard = base64.b64encode(raw).decode().rstrip("=")
    out = []
    if padded != disclosure:
        out.append(padded)
    if standard != disclosure:
        out.append(standard)
    last = disclosure[-1]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    unused_bits = {2: 4, 3: 2}.get(len(disclosure) % 4, 0)
    if unused_bits:
        twin = alphabet[alphabet.index(last) ^ 1]
        out.append(disclosure[:-1] + twin)
    return out


def test_a_padded_or_standard_alphabet_disclosure_is_refused_not_rehashed() -> None:
    world = GEN.World()
    tilde_name = world.disclose("motto", "a?>?>~~")  # standard-alphabet bytes: '+' and '/' in base64
    payload, disclosures = world.standard()
    payload["_sd"] = sorted([*payload["_sd"], GEN.digest(tilde_name)])
    issued = world.issue(payload, [*disclosures, tilde_name])
    assert _verdict(issued)[0] == "accept"
    tried = 0
    for original in [*disclosures, tilde_name]:
        for spelling in _variants(original):
            tried += 1
            code = _refused(_swap_disclosure(issued, original, spelling))
            assert code == "disclosure_not_canonical", (spelling, code)
    assert tried >= 4
    # Upper-casing the issuer JWT's alphabet or padding it is refused too: one presentation, one spelling.
    jwt, rest = issued.split("~", 1)
    head, body, sig = jwt.split(".")
    assert _refused(f"{head}=.{body}.{sig}~{rest}") == "issuer_jwt_malformed"
    # A digest in the payload in another spelling is refused, never read as a decoy.
    other = dict(payload, _sd=[d + "=" for d in payload["_sd"]])
    assert _refused(world.issue(other, [])) == "digest_malformed"
    # The KB-JWT's sd_hash in another spelling does not bind the presentation.
    sd = _sd()
    holder = sd.key_from_jwk(world.holder.jwk)
    padded_hash = GEN.digest(issued) + "="
    presented = world.present(issued, bound=padded_hash)
    with pytest.raises(sd.SdJwtError) as caught:
        sd.verify_key_binding(sd.parse(presented), holder)
    assert caught.value.code == "kb_jwt_sd_hash"


def test_a_doubled_or_missing_tilde_an_empty_disclosure_and_a_trailing_newline_are_refused() -> None:
    world = GEN.World()
    presented = world.presentation()
    assert _verdict(presented)[0] == "accept"
    payload, disclosures = world.standard()
    issued = world.issue(payload, disclosures)
    jwt = issued.split("~", 1)[0]
    kb = presented.rsplit("~", 1)[1]
    bad = {
        "doubled tilde": issued.replace("~", "~~", 1),
        "doubled tilde before the KB-JWT": presented.replace("~" + kb, "~~" + kb),
        "missing final tilde": issued[:-1],
        "no tilde at all": jwt,
        "trailing newline": presented + "\n",
        "trailing CRLF": issued + "\r\n",
        "leading space": " " + issued,
        "space inside a disclosure": issued.replace(disclosures[0], disclosures[0][:5] + " " + disclosures[0][5:]),
        "tab separator": issued.replace("~", "\t", 1),
        "comma separator": issued.replace("~", ",", 1),
        "extra dot in the JWT": issued.replace(".", "..", 1),
        "empty disclosure in the middle": issued.replace("~" + disclosures[1] + "~", "~~" + disclosures[1] + "~"),
        "disclosure where the KB-JWT goes": jwt + "~" + "~".join(disclosures),
        "a KB-JWT followed by a tilde": presented + "~",
        "non-ASCII": issued.replace("~", "∼", 1),
    }
    for label, text in bad.items():
        assert _verdict(text)[0] == "refuse", label
        assert SECOND.read(text)["verdict"] == "refuse", label
    # An empty JSON-whitespace variant inside a disclosure is the issuer's chosen bytes: its own digest, and only
    # accepted when the payload carries that digest.
    spaced = base64.urlsafe_b64encode(b'[ "s1", "agent_name", "x" ]').decode().rstrip("=")
    payload2 = world.payload(_sd=[GEN.digest(spaced)])
    assert _verdict(world.issue(payload2, [spaced]))[0] == "accept"
    compact_twin = base64.urlsafe_b64encode(b'["s1","agent_name","x"]').decode().rstrip("=")
    assert _refused(world.issue(payload2, [compact_twin])) == "disclosure_unused"


def test_a_disclosure_listed_twice_a_digest_referenced_twice_an_unused_disclosure_or_one_naming_a_claim_already_present_is_refused() -> None:
    world = GEN.World()
    payload, disclosures = world.standard()
    name, operator, element = disclosures
    assert _verdict(world.issue(payload, disclosures))[0] == "accept"
    # Reordering the disclosures changes nothing.
    assert _verdict(world.issue(payload, [element, operator, name]))[0] == "accept"
    cases: dict[str, tuple[dict[str, Any], list[str], str]] = {
        "listed twice": (payload, [name, name, operator, element], "disclosure_repeated"),
        "digest twice in one _sd": (dict(payload, _sd=[*payload["_sd"], GEN.digest(name)]), disclosures,
                                    "digest_repeated"),
        "digest in two arrays": (dict(payload, extra=[{"...": GEN.digest(element)}]), disclosures,
                                          "digest_repeated"),
        "decoy twice": (dict(payload, _sd=[*payload["_sd"], GEN.digest("decoy"), GEN.digest("decoy")]), disclosures,
                        "digest_repeated"),
        "unused": (payload, [*disclosures, world.disclose("unreferenced", 1)], "disclosure_unused"),
        "names a claim already present": (dict(payload, agent_name="plain"), disclosures,
                                          "disclosure_names_present_claim"),
        "element disclosure in _sd": (dict(payload, _sd=[*payload["_sd"], GEN.digest(element)],
                                           capabilities=["write"]), disclosures, "disclosure_kind_mismatch"),
    }
    for label, (body, listed, code) in cases.items():
        text = world.issue(body, listed)
        assert _refused(text) == code, label
        assert SECOND.read(text)["verdict"] == "refuse", label
    # Two disclosures with one claim name at one level: the second names a claim already present.
    twin = world.disclose("agent_name", "other")
    body = dict(payload, _sd=sorted([*payload["_sd"], GEN.digest(twin)]))
    assert _refused(world.issue(body, [*disclosures, twin])) == "disclosure_names_present_claim"
    # A recursive disclosure whose inner digest repeats an outer one.
    inner = world.disclose("nested", {"_sd": [GEN.digest(name)]})
    body = dict(payload, _sd=sorted([*payload["_sd"], GEN.digest(inner)]))
    assert _refused(world.issue(body, [*disclosures, inner])) == "digest_repeated"
    # A duplicated JSON member in a disclosure or the payload is refused, never resolved first-wins or last-wins.
    dup = base64.urlsafe_b64encode(b'["s","agent_name",{"a":1,"a":2}]').decode().rstrip("=")
    assert _refused(world.issue(world.payload(_sd=[GEN.digest(dup)]), [dup])) == "disclosure_malformed"


def test_an_independent_reader_that_never_imports_sd_jwt_py_reaches_the_same_digests_on_every_case_and_the_rfc_9901_examples() -> None:
    source = (DATA / "second_reader.py").read_text(encoding="utf-8")
    assert "agent_evidence_verify" not in source and "sd_jwt" not in source.replace("SD-JWT", "")
    sd = _sd()
    rfc = PUBLISHED["rfc9901"]
    for disclosure in rfc["disclosures"]:
        assert sd.disclosure_digest(disclosure["disclosure"]) == disclosure["sha256"] == SECOND.sha(
            disclosure["disclosure"])
    issuer = sd.key_from_jwk(rfc["issuer_key"])
    texts = [rfc["issued"], rfc["presented"], rfc["vc_issued"]]
    for text in texts:
        p = sd.parse(text)
        assert sd.verify_jws(p.issuer_jwt, [issuer], frozenset({"ES256"}))
    presented = sd.parse(rfc["presented"])
    assert sd.sd_hash(presented) == rfc["presented_sd_hash"] == SECOND.read(rfc["presented"])["sd_hash"]
    holder = sd.holder_key(presented.issuer_jwt.payload["cnf"])
    bound = sd.verify_key_binding(presented, holder)
    assert (bound.nonce, bound.aud) == ("1234567890", "https://verifier.example.org")
    processed = sd.process(presented.issuer_jwt.payload, presented.disclosures)
    assert processed["nationalities"] == ["US"] and processed["family_name"] == "Doe"
    assert "_sd" not in processed and "_sd_alg" not in processed
    # Every case this suite builds, judged by both readers, with and without the plain-claims profile.
    world = GEN.World()
    payload, disclosures = world.standard()
    name, _operator, element = disclosures
    cnf_twin = world.disclose("cnf", {})
    cases = [world.presentation(), world.issue(payload, disclosures), world.issue(payload, []),
             world.issue(payload, [element]), world.issue(payload, [name, name]),
             world.issue(dict(payload, agent_name="x"), disclosures),
             world.issue(payload, [*disclosures, world.disclose("loose", 1)]),
             world.issue(world.payload(_sd=[GEN.digest(cnf_twin)]), [cnf_twin]),
             world.issue(world.payload(cnf={"_sd": [GEN.digest(name)]}), [name]),
             world.issue(world.payload(status={"status_list": [{"...": GEN.digest(element)}]}), [element]),
             world.issue(world.payload(_sd_alg="sha-512"), []), world.issue(world.payload(_sd="x"), []),
             world.issue(world.payload(deep={"_sd_alg": "sha-256"}), []),
             world.issue(world.payload(arr=[{"...": GEN.digest(element), "k": 1}]), [element]),
             *texts]
    vc_cnf = world.disclose("cnf", {"jwk": world.holder.jwk})
    no_cnf = world.payload(cnf=None)
    no_cnf["_sd"] = [GEN.digest(vc_cnf)]
    cases.append(world.issue(no_cnf, [vc_cnf]))
    agreed = 0
    for text in cases:
        for plain in (frozenset(), sd.PLAIN_VC_CLAIMS):
            ours, theirs = _verdict(text, plain), SECOND.read(text, plain)
            assert ours[0] == theirs["verdict"], (text[:50], plain, ours, theirs)
            if ours[0] == "accept":
                assert list(ours[1]) == [theirs["digests"], theirs["sd_hash"]]
            agreed += 1
    assert agreed == 2 * len(cases)
    # A disclosure of any other shape is refused by both readers: its salt a non-empty string, two or three members,
    # and a claim name that is a string other than _sd and ...
    shapes = {"an empty salt": ["", "agent_name", "x"], "a number salt": [5, "agent_name", "x"],
              "a null salt": [None, "agent_name", "x"], "one member": ["c2FsdA"],
              "four members": ["c2FsdA", "agent_name", 1, 2], "an _sd name": ["c2FsdA", "_sd", 1],
              "a ... name": ["c2FsdA", "...", 1], "a number name": ["c2FsdA", 1, 1], "an object": {"salt": "c2FsdA"}}
    for label, shape in shapes.items():
        odd = GEN.b64(GEN.compact(shape))
        text = world.issue(world.payload(_sd=[GEN.digest(odd)]), [odd])
        assert _refused(text) == "disclosure_malformed", label
        assert SECOND.read(text)["verdict"] == "refuse", label
    # The profile's plain claims, and anything under one, are never disclosable.
    assert _refused(cases[7], sd.PLAIN_VC_CLAIMS) == "disclosure_names_plain_claim"
    assert _refused(cases[8], sd.PLAIN_VC_CLAIMS) == "disclosure_names_plain_claim"
    assert _refused(cases[-1], sd.PLAIN_VC_CLAIMS) == "disclosure_names_plain_claim"
