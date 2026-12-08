"""The agent credential reader: SD-JWT VC with pinned issuer keys, key binding to the relying party's request,
a 24-hour lifetime, a Token Status List, and identity that never becomes authority.

The modules under test are imported inside each test, so on a tree without them every test fails on its own.
"""

from __future__ import annotations

import importlib.util
import itertools
import json
import runpy
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(__file__).resolve().parent / "data" / "agent-credential"
EXAMPLE = ROOT / "examples" / "agent-credential"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"agent_credential_{name}", DATA / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


GEN = _load("generate")
_COUNT = itertools.count()


def _decide(tmp: Path, world: Any, presentation: str | None = None, token: str | None = "default",
            remove: tuple[str, ...] = (), **over: Any) -> tuple[str, str, dict[str, Any]]:
    from agent_evidence_verify.core import adjudicate
    directory = tmp / f"case-{next(_COUNT)}"
    text = world.presentation() if presentation is None else presentation
    status = world.status_token({GEN.IDX + 1: 1}) if token == "default" else token
    case, policy = GEN.write_case(directory, "agent-credential", text, status, world.assessment(**over))
    for name in remove:
        (directory / f"{name}.txt").unlink()
    result = adjudicate(case, policy, directory)
    return result["decision"], result["reason"], result["scope"]


def _issue(world: Any, payload_over: dict[str, Any] | None = None, extra: list[str] | None = None,
           **present: Any) -> str:
    payload, disclosures = world.standard()
    for name, value in (payload_over or {}).items():
        if value is None:
            payload.pop(name, None)
        else:
            payload[name] = value
    return world.present(world.issue(payload, [*disclosures, *(extra or [])]), **present)


def test_a_presentation_whose_kb_jwt_nonce_or_aud_differs_from_the_verifier_request_is_refused(tmp_path: Path) -> None:
    for issuer_alg, holder_alg in (("EdDSA", "ES256"), ("ES256", "EdDSA")):
        world = GEN.World(issuer_alg, holder_alg)
        assert _decide(tmp_path, world)[:2] == ("supported", "credential_in_force")
        refused = {
            "other nonce": (world.presentation(nonce="request-nonce-0002"), "kb_nonce_mismatch"),
            "nonce case variant": (world.presentation(nonce=GEN.NONCE.upper()), "kb_nonce_mismatch"),
            "other audience": (world.presentation(aud="https://other.example"), "kb_aud_mismatch"),
            "audience with a trailing slash": (world.presentation(aud=GEN.AUD + "/"), "kb_aud_mismatch"),
            "audience as a list": (world.presentation(extra={"aud": [GEN.AUD]}), "kb_jwt_malformed"),
            "KB-JWT by another key": (world.presentation(key=world.stranger), "kb_jwt_signature"),
            "KB-JWT of another type": (world.presentation(header={"alg": holder_alg, "typ": "JWT"}), "kb_jwt_typ"),
            "no KB-JWT": (world.issue(*world.standard()), "key_binding_missing"),
            "KB-JWT iat in the future": (world.presentation(iat=GEN.T + 1), "kb_iat_outside_window"),
            "KB-JWT iat 301 s old": (world.presentation(iat=GEN.T - 301), "kb_iat_outside_window"),
        }
        for label, (text, reason) in refused.items():
            assert _decide(tmp_path, world, text)[:2] == ("contradicted", reason), (issuer_alg, label)
        assert _decide(tmp_path, world, world.presentation(iat=GEN.T - 300))[0] == "supported"
        seen = {"nonce": GEN.NONCE, "aud": GEN.AUD, "at": GEN.T, "used_nonces": [GEN.NONCE]}
        assert _decide(tmp_path, world, verifier_request=seen)[:2] == ("contradicted", "kb_nonce_replayed")
        assert _decide(tmp_path, world, world.presentation(iat=GEN.T))[0] == "supported"
        # A captured presentation answers one request: another request's nonce refuses it.
        captured = world.presentation()
        other = {"nonce": "request-nonce-0009", "aud": GEN.AUD, "at": GEN.T, "used_nonces": []}
        assert _decide(tmp_path, world, captured, verifier_request=other)[:2] == ("contradicted", "kb_nonce_mismatch")
        # The KB-JWT signs the presented order: reordering the disclosures after signing breaks sd_hash.
        payload, (a, b, c) = world.standard()
        signed = world.present(world.issue(payload, [a, b, c]))
        kb = signed.rsplit("~", 1)[1]
        reordered = world.issue(payload, [c, a, b]) + kb
        assert _decide(tmp_path, world, reordered)[:2] == ("contradicted", "kb_jwt_sd_hash")
        # The same KB-JWT appended twice turns the first into a disclosure that is no disclosure.
        assert _decide(tmp_path, world, signed + "~" + kb)[1] == "disclosure_not_canonical"


def test_lifetime_of_24_hours_admits_and_one_second_more_or_a_fractional_time_is_refused(tmp_path: Path) -> None:
    world = GEN.World()
    iat = GEN.T - 600

    def decide(**payload: Any) -> tuple[str, str]:
        return _decide(tmp_path, world, _issue(world, payload))[:2]

    assert decide(iat=iat, exp=iat + 86400) == ("supported", "credential_in_force")
    assert decide(iat=iat, exp=iat + 86401) == ("contradicted", "lifetime_over_24_hours")
    assert decide(iat=iat, exp=iat) == ("contradicted", "lifetime_over_24_hours")
    assert decide(iat=iat, exp=iat - 1) == ("contradicted", "lifetime_over_24_hours")
    assert decide(iat=GEN.T - 3600, exp=GEN.T) == ("contradicted", "credential_not_in_force")
    assert decide(iat=GEN.T - 3600, exp=GEN.T + 1)[0] == "supported"
    assert decide(iat=GEN.T, exp=GEN.T + 60)[0] == "supported"
    assert decide(iat=GEN.T + 1, exp=GEN.T + 60) == ("contradicted", "credential_not_in_force")
    assert decide(nbf=GEN.T) == ("supported", "credential_in_force")
    assert decide(nbf=GEN.T + 1) == ("contradicted", "credential_not_in_force")
    for bad in ({"iat": float(iat)}, {"exp": float(iat + 60)}, {"iat": iat + 0.5}, {"nbf": float(GEN.T)},
                {"iat": True}, {"exp": str(iat + 60)}, {"iat": None}, {"exp": None}, {"iat": -1}):
        assert decide(**bad) == ("contradicted", "time_malformed"), bad
    # 2**53 - 1 is the last integer the strict reader admits; one over is no JSON this package reads.
    assert decide(iat=2**53 - 2, exp=2**53 - 1) == ("contradicted", "credential_not_in_force")


def test_an_absent_issuer_key_set_status_list_or_verifier_request_is_not_established(tmp_path: Path) -> None:
    world = GEN.World()
    assert _decide(tmp_path, world)[0] == "supported"
    absent = {
        "issuer key set": ({"issuer_key_set": None}, (), "issuer_key_set_unavailable"),
        "empty issuer key set": ({"issuer_key_set": {"iss": GEN.ISS, "keys": []}}, (), "issuer_key_set_unavailable"),
        "verifier request": ({"verifier_request": None}, (), "verifier_request_unavailable"),
        "status list in the policy": ({"status_list": None}, (), "status_list_unavailable"),
        "status list file": ({}, ("status-list",), "status_list_unavailable"),
        "presentation file": ({}, ("presentation",), "presentation_unavailable"),
    }
    for label, (over, remove, reason) in absent.items():
        assert _decide(tmp_path, world, remove=remove, **over)[:2] == ("not_established", reason), label
    # A forged presentation with no status list is still no verdict, never valid.
    forged = _issue(world, {"iss": "https://forged.example"})
    assert _decide(tmp_path, world, forged, status_list=None)[0] == "not_established"
    # A stale or foreign list, or one holding a value outside 0, 1, 2, is cannot tell.
    for token, reason in ((world.status_token(iat=GEN.T - 7200, ttl=3600), "status_list_stale"),
                          (world.status_token(key=world.stranger), "status_list_signature"),
                          (world.status_token({GEN.IDX: 3}), "status_unknown_value"),
                          ("not a jwt", "status_list_unreadable")):
        assert _decide(tmp_path, world, token=token)[:2] == ("not_established", reason)


def test_the_vendored_corpora_and_recipes_keep_every_decision_after_the_shared_modules(tmp_path: Path) -> None:
    generator = runpy.run_path(str(ROOT / "scripts" / "build-recipes.py"))
    source = json.loads((ROOT / "docs" / "recipe-source.json").read_text(encoding="utf-8"))
    committed = json.loads((ROOT / "docs" / "recipes.json").read_text(encoding="utf-8"))
    built = generator["build"](ROOT, source)
    key = lambda r: (r["claim_type"], r["case"])  # noqa: E731
    assert {key(r): (r["case_id"], r["expected_decision"], r["expected_reason"]) for r in built["recipes"]} == {
        key(r): (r["case_id"], r["expected_decision"], r["expected_reason"]) for r in committed["recipes"]}
    ours = [r for r in built["recipes"] if r["claim_type"] == "agent_credential/v1"]
    assert [(r["expected_decision"], r["expected_reason"]) for r in ours] == [("supported", "credential_in_force")]
    # The committed example is the generator's output, byte for byte.
    GEN.example(tmp_path)
    for path in sorted(tmp_path.iterdir()):
        assert (EXAMPLE / path.name).read_bytes() == path.read_bytes(), path.name
    # The vendored identity corpora keep their declared outcomes with the shared modules loaded.
    from agent_evidence_verify import sd_jwt, status_list  # noqa: F401
    from agent_evidence_verify.adapters import payment_mandate
    payment = ROOT / "tests" / "data" / "payment-mandate"
    manifest = json.loads((payment / "MANIFEST.json").read_text(encoding="utf-8"))
    for entry in manifest["vectors"]:
        assert payment_mandate.judge(payment / entry["path"] / "case.json") == (
            entry["expected"]["decision"], entry["expected"]["reason"]), entry["id"]


def test_a_claim_the_reader_checks_or_any_member_under_status_or_cnf_carried_as_a_disclosure_is_refused_and_an_absent_status_or_cnf_never_reads_valid(tmp_path: Path) -> None:  # noqa: E501
    from agent_evidence_verify import sd_jwt
    world = GEN.World()
    base = world.payload()
    for name in sorted(sd_jwt.PLAIN_VC_CLAIMS):
        value = base.get(name, {"iss": GEN.ISS, "nbf": GEN.T - 10, "vct#integrity": "sha256-x",
                                "aka_vcts": ["https://credentials.example/agent"]}.get(name))
        hidden = world.disclose(name, value)
        payload, disclosures = world.standard()
        payload.pop(name, None)
        payload["_sd"] = sorted([*payload["_sd"], GEN.digest(hidden)])
        text = world.present(world.issue(payload, [*disclosures, hidden]))
        assert _decide(tmp_path, world, text)[:2] == ("contradicted", "disclosure_names_plain_claim"), name
    jwk_member = world.disclose("jwk", world.holder.jwk)
    idx_member = world.disclose("idx", GEN.IDX)
    slot = world.disclose("status_list", {"idx": GEN.IDX, "uri": GEN.URI})
    element = world.disclose({"idx": GEN.IDX, "uri": GEN.URI})
    nested = {
        "jwk under cnf": ({"cnf": {"_sd": [GEN.digest(jwk_member)]}}, [jwk_member]),
        "idx under status_list": ({"status": {"status_list": {"uri": GEN.URI, "_sd": [GEN.digest(idx_member)]}}},
                                  [idx_member]),
        "status_list under status": ({"status": {"_sd": [GEN.digest(slot)]}}, [slot]),
        "an element under aka_vcts": ({"aka_vcts": [{"...": GEN.digest(element)}]}, [element]),
        "a decoy under cnf": ({"cnf": {"jwk": world.holder.jwk, "_sd": [GEN.digest("decoy")]}}, []),
    }
    for label, (over, extra) in nested.items():
        assert _decide(tmp_path, world, _issue(world, over, extra))[:2] == (
            "contradicted", "disclosure_names_plain_claim"), label
    assert _decide(tmp_path, world, _issue(world, {"status": None}))[:2] == ("contradicted", "status_absent")
    assert _decide(tmp_path, world, _issue(world, {"cnf": None}))[:2] == ("contradicted", "cnf_absent")
    for status in ({"status_list": {"idx": True, "uri": GEN.URI}}, {"status_list": {"idx": -1, "uri": GEN.URI}},
                   {"status_list": {"idx": GEN.IDX}}, {"status_list": {"uri": GEN.URI}}, {"other": {}}, []):
        assert _decide(tmp_path, world, _issue(world, {"status": status}))[:2] == (
            "contradicted", "status_reference_malformed"), status
    private = dict(world.holder.jwk, d="AAAA")
    assert _decide(tmp_path, world, _issue(world, {"cnf": {"jwk": private}}))[:2] == ("contradicted", "cnf_malformed")
    # The issuer-signed claims the reader checks: issuer, type, signature and header.
    assert _decide(tmp_path, world, _issue(world, {"iss": "https://issuer.example/"}))[1] == "issuer_mismatch"
    assert _decide(tmp_path, world, _issue(world, {"vct": VCT_OTHER}))[1] == "vct_mismatch"
    also = _issue(world, {"vct": VCT_OTHER, "aka_vcts": [GEN.VCT]})
    assert _decide(tmp_path, world, also)[0] == "supported"
    payload, disclosures = world.standard()
    for header, reason in (({"alg": "EdDSA", "typ": "vc+sd-jwt"}, "credential_typ"),
                           ({"alg": "EdDSA", "typ": "dc+sd-jwt", "crit": ["x"]}, "issuer_jwt_malformed"),
                           ({"alg": "none", "typ": "dc+sd-jwt"}, "issuer_signature"),
                           ({"alg": "ES256", "typ": "dc+sd-jwt"}, "issuer_signature")):
        text = world.present(world.issue(payload, disclosures, header=header))
        assert _decide(tmp_path, world, text)[1] == reason, header
    stranger = world.present(world.issue(payload, disclosures, key=world.stranger))
    assert _decide(tmp_path, world, stranger)[1] == "issuer_signature"
    # A key the header names is never used: a stranger-signed credential naming the stranger's key is refused.
    named = {"alg": "EdDSA", "typ": "dc+sd-jwt", "jwk": world.stranger.jwk}
    assert _decide(tmp_path, world, world.present(world.issue(payload, disclosures, header=named,
                                                              key=world.stranger)))[1] == "issuer_signature"


VCT_OTHER = "https://credentials.example/agent/v2"


def test_the_credential_alone_never_satisfies_a_payment_mandate_or_raises_a_tier(tmp_path: Path) -> None:
    from agent_evidence_verify import sd_jwt
    from agent_evidence_verify.adapters import agent_credential, payment_mandate
    assert agent_credential.TIERS == ("scored", "declared", "verified", "credentialed")
    assert [agent_credential.tier_rank(t) for t in agent_credential.TIERS] == [0, 1, 2, 3]
    world = GEN.World()
    verdict, _, scope = _decide(tmp_path, world)
    assert (verdict, scope["evidence_tier"]) == ("supported", "credentialed")
    assert scope["authority"].startswith("none")
    claims_text = json.dumps(scope).lower()
    assert not any(word in claims_text for word in ("amount", "merchant", "currency", "spend_limit"))
    # Holder-written tier claims, disclosed or in the KB-JWT, never raise the tier of a credential that fails.
    boast = world.disclose("evidence_tier", "credentialed")
    payload, disclosures = world.standard()
    payload["_sd"] = sorted([*payload["_sd"], GEN.digest(boast)])
    raised = world.present(world.issue(payload, [*disclosures, boast]), extra={"evidence_tier": "credentialed"})
    revoked = world.status_token({GEN.IDX: 1})
    verdict, reason, scope = _decide(tmp_path, world, raised, token=revoked)
    assert (verdict, reason, scope["evidence_tier"]) == ("contradicted", "status_invalid", "declared")
    for token, remove in ((world.status_token({GEN.IDX: 3}), ()), (world.status_token(), ("status-list",))):
        verdict, _, scope = _decide(tmp_path, world, raised, token=token, remove=remove)
        assert (verdict, scope["evidence_tier"]) == ("not_established", "declared")
    # An issuer-signed tier claim is not read either: the tier comes from the checks alone.
    low = _issue(world, {"evidence_tier": "scored"})
    assert _decide(tmp_path, world, low)[2]["evidence_tier"] == "credentialed"
    # A payment record whose only authority is this credential is refused by the payment reader.
    presented = sd_jwt.parse(world.presentation())
    claims = sd_jwt.process(presented.issuer_jwt.payload, presented.disclosures, sd_jwt.PLAIN_VC_CLAIMS)
    terms = {"max_amount_minor": 100, "currency": "USD", "merchant": "shop.example", "expires_at": "2030-01-01"}
    records = [
        {"credential": claims},
        {"credential": dict(claims, mandate_digest=payment_mandate.digest_of(terms)),
         "mandate": {"terms": terms, "digest": payment_mandate.digest_of(terms)}},
        {"credential": claims, "mandate": {"terms": terms, "digest": payment_mandate.digest_of(terms),
                                           "signature": {"key_id": claims["cnf"]["jwk"]["x"]}}},
    ]
    for record in records:
        assert payment_mandate.decide(record) == ("rejected", "mandate_unsigned"), record.keys()
