"""The agent credential reader: SD-JWT VC with pinned issuer keys, key binding to the relying party's request,
a 24-hour lifetime, a Token Status List, and identity that never becomes authority.

The modules under test are imported inside each test, so on a tree without them every test fails on its own.
"""

from __future__ import annotations

import ast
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
    # A present null is a malformed time, never an absent one.
    payload, disclosures = world.standard()
    payload["nbf"] = None
    assert _decide(tmp_path, world, world.present(world.issue(payload, disclosures)))[:2] == (
        "contradicted", "time_malformed")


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
    key = lambda r: (r["claim_type"], r["case"])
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


def test_a_claim_the_reader_checks_or_any_member_under_status_or_cnf_carried_as_a_disclosure_is_refused_and_an_absent_status_or_cnf_never_reads_valid(tmp_path: Path) -> None:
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


REQUEST = {"nonce": GEN.NONCE, "aud": GEN.AUD, "at": GEN.T, "used_nonces": ["request-nonce-0000"]}
ABSENCE = ("presentation_unavailable", "issuer_key_set_unavailable", "verifier_request_unavailable",
           "evidence_time_unavailable", "used_nonces_unavailable", "status_list_unavailable")
_MISSING = object()


def _judged(tmp: Path, world: Any, assessment: dict[str, Any], presentation: str | None = None,
            remove: tuple[str, ...] = (), token: str | None = None) -> tuple[str, str, dict[str, Any]]:
    """The decision on an assessment given whole (a None member is JSON null); a CaseError is ("case_error", ...)."""
    from agent_evidence_verify import CaseError
    from agent_evidence_verify.core import adjudicate
    directory = tmp / f"case-{next(_COUNT)}"
    text = world.presentation() if presentation is None else presentation
    status = world.status_token({GEN.IDX + 1: 1}) if token is None else token
    case, policy = GEN.write_case(directory, "agent-credential", text, status, assessment)
    for name in remove:
        (directory / f"{name}.txt").unlink()
    try:
        result = adjudicate(case, policy, directory)
    except CaseError as exc:
        return "case_error", str(exc), {}
    return result["decision"], result["reason"], result["scope"]


def test_a_signature_and_key_binding_that_verify_with_a_status_that_cannot_be_established_report_declared_and_no_decision_reports_verified(tmp_path: Path) -> None:
    world = GEN.World()
    presented = world.presentation()
    # The issuer signature and the key binding verify; only the status decides.
    assert _decide(tmp_path, world, presented)[:2] == ("supported", "credential_in_force")
    unknown = {
        "stale": (world.status_token(iat=GEN.T - 7200, ttl=3600), "status_list_stale"),
        "issued after T": (world.status_token(iat=GEN.T + 1), "status_list_stale"),
        "expired": (world.status_token(ttl=None, exp=GEN.T), "status_list_stale"),
        "no window": (world.status_token(ttl=None, exp=None), "status_list_window_absent"),
        "another key": (world.status_token(key=world.stranger), "status_list_signature"),
        "another typ": (world.status_token(typ="application/statuslist+jwt"), "status_list_typ"),
        "another uri": (world.status_token(sub=GEN.URI + "/"), "status_list_subject"),
        "a value outside 0, 1, 2": (world.status_token({GEN.IDX: 3}), "status_unknown_value"),
        "unreadable": ("not a jwt", "status_list_unreadable"),
    }
    for label, (token, reason) in unknown.items():
        verdict, why, scope = _decide(tmp_path, world, presented, token=token)
        assert (verdict, why, scope["evidence_tier"]) == ("not_established", reason, "declared"), label
    for over, remove in (({"status_list": None}, ()), ({}, ("status-list",))):
        verdict, _, scope = _decide(tmp_path, world, presented, remove=remove, **over)
        assert (verdict, scope["evidence_tier"]) == ("not_established", "declared"), remove
    # Every outcome the reader reaches: the tiers are exactly declared and credentialed, credentialed iff supported.
    payload, disclosures = world.standard()
    replayed = dict(REQUEST, used_nonces=[GEN.NONCE])
    cases: list[tuple[str, dict[str, Any], str | None, tuple[str, str]]] = [
        (presented, {}, None, ("supported", "credential_in_force")),
        (presented + "\n", {}, None, ("contradicted", "serialization_malformed")),
        (world.present(world.issue(payload, disclosures, header={"alg": "EdDSA", "typ": "vc+sd-jwt"})), {}, None,
         ("contradicted", "credential_typ")),
        (world.present(world.issue(payload, disclosures, key=world.stranger)), {}, None,
         ("contradicted", "issuer_signature")),
        (world.present(world.issue(payload, [*disclosures, world.disclose("loose", 1)])), {}, None,
         ("contradicted", "disclosure_unused")),
        (_issue(world, {"iss": "https://other.example"}), {}, None, ("contradicted", "issuer_mismatch")),
        (_issue(world, {"vct": VCT_OTHER}), {}, None, ("contradicted", "vct_mismatch")),
        (_issue(world, {"iat": float(GEN.T - 600)}), {}, None, ("contradicted", "time_malformed")),
        (_issue(world, {"exp": GEN.T - 600 + 86401}), {}, None, ("contradicted", "lifetime_over_24_hours")),
        (_issue(world, {"nbf": GEN.T + 1}), {}, None, ("contradicted", "credential_not_in_force")),
        (_issue(world, {"cnf": None}), {}, None, ("contradicted", "cnf_absent")),
        (world.issue(payload, disclosures), {}, None, ("contradicted", "key_binding_missing")),
        (world.presentation(nonce="request-nonce-0002"), {}, None, ("contradicted", "kb_nonce_mismatch")),
        (world.presentation(aud="https://other.example"), {}, None, ("contradicted", "kb_aud_mismatch")),
        (presented, {"verifier_request": replayed}, None, ("contradicted", "kb_nonce_replayed")),
        (world.presentation(iat=GEN.T - 301), {}, None, ("contradicted", "kb_iat_outside_window")),
        (_issue(world, {"status": None}), {}, None, ("contradicted", "status_absent")),
        (_issue(world, {"status": {"status_list": {"idx": -1, "uri": GEN.URI}}}), {}, None,
         ("contradicted", "status_reference_malformed")),
        (presented, {}, world.status_token({GEN.IDX: 1}), ("contradicted", "status_invalid")),
        (presented, {}, world.status_token({GEN.IDX: 2}), ("contradicted", "status_suspended")),
        (presented, {"issuer_key_set": None}, None, ("not_established", "issuer_key_set_unavailable")),
        (presented, {}, world.status_token({GEN.IDX: 3}), ("not_established", "status_unknown_value")),
    ]
    tiers = set()
    for text, over, token, expected in cases:
        verdict, reason, scope = _decide(tmp_path, world, text, token=token or "default", **over)
        assert (verdict, reason) == expected, expected
        tier = scope["evidence_tier"]
        assert tier in ("declared", "credentialed") and (tier == "credentialed") == (verdict == "supported"), expected
        tiers.add(tier)
    assert tiers == {"declared", "credentialed"}


def test_a_verifier_request_without_its_used_nonce_set_instant_nonce_or_aud_is_not_established_and_a_malformed_member_is_refused_without_a_verdict(tmp_path: Path) -> None:
    from agent_evidence_verify.adapters import agent_credential
    world = GEN.World()
    forged = _issue(world, {"iss": "https://forged.example"})
    base = world.assessment()
    assert _judged(tmp_path, world, base, forged)[:2] == ("contradicted", "issuer_mismatch")
    # Every presence pattern of the inputs: the first absent one in the order names the reason, before any check.
    members = ("nonce", "aud", "at", "used_nonces")
    dropped_sets = [None, *itertools.chain.from_iterable(itertools.combinations(members, n) for n in range(5))]
    reasons = set()
    for gone, keys, status, dropped in itertools.product((False, True), ("pinned", "absent", "empty"),
                                                         ("given", "absent", "file absent"), dropped_sets):
        assessment = dict(base)
        if keys == "absent":
            del assessment["issuer_key_set"]
        elif keys == "empty":
            assessment["issuer_key_set"] = {"iss": GEN.ISS, "keys": []}
        if status == "absent":
            del assessment["status_list"]
        if dropped is None:
            del assessment["verifier_request"]
        else:
            assessment["verifier_request"] = {k: v for k, v in REQUEST.items() if k not in dropped}
        remove = (("presentation",) if gone else ()) + (("status-list",) if status == "file absent" else ())
        missing = (gone, keys != "pinned", dropped is None or "nonce" in dropped or "aud" in dropped,
                   dropped is None or "at" in dropped, dropped is None or "used_nonces" in dropped, status != "given")
        expected = next((("not_established", reason) for reason, absent in zip(ABSENCE, missing, strict=True)
                         if absent), ("contradicted", "issuer_mismatch"))
        assert _judged(tmp_path, world, assessment, forged, remove)[:2] == expected, (gone, keys, status, dropped)
        reasons.add(expected[1])
    assert reasons == {*ABSENCE, "issuer_mismatch"}
    assert getattr(agent_credential, "ABSENCE_ORDER", None) == ABSENCE
    # A member present in the wrong shape, or a member the request does not have, is a CaseError and no verdict,
    # even beside an absent input.
    malformed = {
        "used_nonces a string": {"used_nonces": "request-nonce-0000"}, "used_nonces null": {"used_nonces": None},
        "used_nonces an object": {"used_nonces": {}}, "a number in used_nonces": {"used_nonces": [1]},
        "an empty nonce in used_nonces": {"used_nonces": [""]}, "null in used_nonces": {"used_nonces": [None]},
        "at with a fraction": {"at": GEN.T + 0.5}, "at a float": {"at": float(GEN.T)},
        "at a string": {"at": str(GEN.T)}, "at a boolean": {"at": True}, "at null": {"at": None},
        "at negative": {"at": -1}, "at past 2**53 - 1": {"at": 2**53},
        "an empty nonce": {"nonce": ""}, "a number nonce": {"nonce": 1}, "a null nonce": {"nonce": None},
        "a list nonce": {"nonce": [GEN.NONCE]}, "an empty aud": {"aud": ""}, "a list aud": {"aud": [GEN.AUD]},
        "a null aud": {"aud": None}, "an extra member": {"extra": 1}, "a client_id": {"client_id": GEN.AUD},
    }
    for label, change in malformed.items():
        for remove, drop in (((), None), (("presentation",), None), ((), "used_nonces"), ((), "at"), ((), "nonce")):
            if drop in change:
                continue
            request = {k: v for k, v in {**REQUEST, **change}.items() if k != drop}
            outcome = _judged(tmp_path, world, dict(base, verifier_request=request), forged, remove)
            assert outcome[0] == "case_error", (label, remove, drop, outcome)
    for request in ([], "request", 5, None, [REQUEST]):
        assert _judged(tmp_path, world, dict(base, verifier_request=request))[0] == "case_error", request
    # The domain as a property: a member is accepted exactly when it is in its language.
    from agent_evidence_verify import CaseError
    from agent_evidence_verify.core import adjudicate
    from hypothesis import given, settings
    from hypothesis import strategies as st
    language = {"nonce": lambda v: isinstance(v, str) and v != "", "aud": lambda v: isinstance(v, str) and v != "",
                "at": lambda v: type(v) is int and 0 <= v <= 2**53 - 1,
                "used_nonces": lambda v: type(v) is list and all(isinstance(n, str) and n != "" for n in v)}
    scalars = (st.none() | st.booleans() | st.integers(-(2**60), 2**60) | st.floats(allow_nan=False)
               | st.text(max_size=6))
    values = st.recursive(scalars, lambda inner: st.lists(inner, max_size=3) | st.dictionaries(
        st.text(max_size=3), inner, max_size=2), max_leaves=5) | st.lists(st.text(min_size=1, max_size=4), max_size=3)
    directory = tmp_path / "property"
    case, policy = GEN.write_case(directory, "agent-credential", world.presentation(),
                                  world.status_token({GEN.IDX + 1: 1}), base)

    def decide(request: Any) -> bool:
        assessment = dict(base, verifier_request=request)
        try:
            adjudicate(case, dict(policy, assessments={"agent-credential": assessment}), directory)
        except CaseError:
            return False
        return True

    @settings(max_examples=300, deadline=None, database=None, derandomize=True)
    @given(member=st.sampled_from(sorted(language)), value=values)
    def shape(member: str, value: Any) -> None:
        assert decide({**REQUEST, member: value}) == language[member](value), (member, value)

    @settings(max_examples=60, deadline=None, database=None, derandomize=True)
    @given(name=st.text(min_size=1, max_size=8).filter(lambda n: n not in language), value=values)
    def extra(name: str, value: Any) -> None:
        assert not decide({**REQUEST, name: value}), name

    shape()
    extra()


def test_the_accepted_type_matches_vct_or_one_aka_vcts_member_byte_for_byte_and_a_case_or_unicode_variant_or_a_malformed_aka_vcts_is_refused(tmp_path: Path) -> None:
    world = GEN.World()

    def judged(text: str, **over: Any) -> tuple[str, str, Any]:
        verdict, reason, scope = _decide(tmp_path, world, text, **over)
        return verdict, reason, scope.get("presented_vct", _MISSING)

    def with_claims(**claims: Any) -> str:
        payload, disclosures = world.standard()
        payload.update(claims)  # a None value is JSON null, never a dropped claim
        return world.present(world.issue(payload, disclosures))

    # The decision names the presented type beside the accepted one, so a match through aka_vcts is visible.
    assert judged(world.presentation()) == ("supported", "credential_in_force", GEN.VCT)
    assert judged(with_claims(vct=VCT_OTHER, aka_vcts=[GEN.VCT])) == ("supported", "credential_in_force", VCT_OTHER)
    two = with_claims(vct=VCT_OTHER, aka_vcts=["https://credentials.example/agent/v0", GEN.VCT])
    assert judged(two) == ("supported", "credential_in_force", VCT_OTHER)
    assert _decide(tmp_path, world, two)[2]["vct"] == GEN.VCT
    # Another spelling of the accepted type, as vct or in aka_vcts, is another type.
    variants = {
        "upper-case scheme and host": "HTTPS://CREDENTIALS.EXAMPLE/agent/v1", "upper case": GEN.VCT.upper(),
        "a trailing slash": GEN.VCT + "/", "a trailing space": GEN.VCT + " ", "a leading space": " " + GEN.VCT,
        "a zero-width space": GEN.VCT.replace("agent", "age\u200bnt"),
        "a Cyrillic a": GEN.VCT.replace("agent", "\u0430gent"),
        "a fullwidth digit": GEN.VCT.replace("v1", "v\uff11"), "percent-encoded": GEN.VCT.replace("agent", "%61gent"),
        "a default port": "https://credentials.example:443/agent/v1",
    }
    for label, variant in variants.items():
        assert judged(with_claims(vct=variant)) == ("contradicted", "vct_mismatch", variant), label
        assert judged(with_claims(vct=VCT_OTHER, aka_vcts=[variant])) == (
            "contradicted", "vct_mismatch", VCT_OTHER), label
    composed, decomposed = "https://credentials.example/agent/caf\u00e9", "https://credentials.example/agent/cafe\u0301"
    for accepted, other in ((composed, decomposed), (decomposed, composed)):
        assert judged(with_claims(vct=accepted), vct=accepted)[0] == "supported"
        assert judged(with_claims(vct=other), vct=accepted)[:2] == ("contradicted", "vct_mismatch")
        assert judged(with_claims(vct=VCT_OTHER, aka_vcts=[other]), vct=accepted)[:2] == (
            "contradicted", "vct_mismatch")
    # aka_vcts is a non-empty array of unique non-empty strings without vct; anything else refuses the type.
    for aka in ([], VCT_OTHER, None, {"0": GEN.VCT}, [VCT_OTHER], [""], [GEN.VCT, GEN.VCT], [1], [None], [[GEN.VCT]]):
        assert judged(with_claims(vct=VCT_OTHER, aka_vcts=aka))[:2] == ("contradicted", "vct_mismatch"), aka
    assert judged(with_claims(**{"vct#integrity": None}))[:2] == ("contradicted", "vct_mismatch")
    # A present null aka_vcts is a malformed list, never an absent one, even beside the accepted vct.
    assert judged(with_claims(aka_vcts=None))[:2] == ("contradicted", "vct_mismatch")
    # A type that is not a string is never recorded as the credential's type.
    for vct in (5, [GEN.VCT], None, {"vct": GEN.VCT}, True):
        assert judged(with_claims(vct=vct)) == ("contradicted", "vct_mismatch", _MISSING), vct
    assert judged(_issue(world, {"vct": None})) == ("contradicted", "vct_mismatch", _MISSING)
    # Nor is holder text no check authenticated: before the issuer signature and the disclosures pass, no type.
    payload, disclosures = world.standard()
    unchecked = {
        "issuer_signature": world.present(world.issue(payload, disclosures, key=world.stranger)),
        "credential_typ": world.present(world.issue(payload, disclosures, header={"alg": "EdDSA", "typ": "JWT"})),
        "disclosure_unused": world.present(world.issue(payload, [*disclosures, world.disclose("loose", 1)])),
        "serialization_malformed": world.presentation() + "\n",
    }
    for reason, text in unchecked.items():
        assert judged(text) == ("contradicted", reason, _MISSING), reason
    assert judged(world.presentation(), issuer_key_set=None)[2] is _MISSING
    # After those checks the type is the issuer's own: recorded even when the issuer is not the pinned one.
    assert judged(_issue(world, {"iss": "https://other.example"})) == ("contradicted", "issuer_mismatch", GEN.VCT)


def test_an_issuer_jwt_typ_other_than_exactly_dc_sd_jwt_such_as_vc_sd_jwt_an_application_prefix_or_a_case_variant_is_refused(tmp_path: Path) -> None:
    canonical = "dc+sd-jwt"
    named = ["vc+sd-jwt", "VC+SD-JWT", "application/dc+sd-jwt", "application/vc+sd-jwt", "Application/dc+sd-jwt",
             "application/DC+SD-JWT", "dc+sd-jwt ", " dc+sd-jwt", "dc+sd-jwt\n", "dc+sd+jwt", "dc-sd-jwt", "sd-jwt",
             "dc+sd-jwt+kb", "kb+jwt", "statuslist+jwt", "JWT", "", "\uff44c+sd-jwt", "dc\uff0bsd-jwt",
             "d\u0441+sd-jwt", "dc+sd\u2011jwt", "dc+sd-\u0458wt", None, 5, [canonical], {"typ": canonical}, _MISSING]
    letters = [{c.lower(), c.upper()} for c in canonical]
    case_variants = sorted({"".join(p) for p in itertools.product(*letters)} - {canonical})
    assert len(case_variants) == 2**7 - 1
    for issuer_alg, holder_alg in (("EdDSA", "ES256"), ("ES256", "EdDSA")):
        world = GEN.World(issuer_alg, holder_alg)
        payload, disclosures = world.standard()

        def decide(typ: Any, alg: str = issuer_alg, w: Any = world, body: Any = payload, ds: Any = disclosures
                   ) -> tuple[str, str]:
            header = {"alg": alg} if typ is _MISSING else {"alg": alg, "typ": typ}
            return _decide(tmp_path, w, w.present(w.issue(body, ds, header=header)))[:2]

        assert decide(canonical) == ("supported", "credential_in_force")
        for typ in [*named, *(case_variants if issuer_alg == "EdDSA" else case_variants[:8])]:
            assert decide(typ) == ("contradicted", "credential_typ"), (issuer_alg, typ)


HARNESS = ROOT / "scripts" / "mutation-check-agent-credential.py"
SRC = ROOT / "src" / "agent_evidence_verify"
KILLING_ROWS = (
    "test_a_signature_and_key_binding_that_verify_with_a_status_that_cannot_be_established_report_declared_and_no_decision_reports_verified",
    "test_a_verifier_request_without_its_used_nonce_set_instant_nonce_or_aud_is_not_established_and_a_malformed_member_is_refused_without_a_verdict",
    "test_the_accepted_type_matches_vct_or_one_aka_vcts_member_byte_for_byte_and_a_case_or_unicode_variant_or_a_malformed_aka_vcts_is_refused",
    "test_an_issuer_jwt_typ_other_than_exactly_dc_sd_jwt_such_as_vc_sd_jwt_an_application_prefix_or_a_case_variant_is_refused",
    "test_a_pinned_list_whose_iss_names_another_issuer_or_whose_nbf_is_after_the_evidence_time_never_reads_valid",
    "test_a_list_the_pinned_issuer_did_not_sign_for_this_uri_reads_cannot_tell_whatever_it_holds_and_only_a_malformed_list_it_signed_for_this_uri_is_refused",
)


def _literals_at(path: Path, positions: dict[str, int]) -> set[str]:
    """Every string literal passed at the given argument position to the named functions of one module."""
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in positions:
            at = positions[node.func.id]
            arg = node.args[at] if len(node.args) > at else None
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                found.add(arg.value)
    return found


def _assigned(path: Path, name: str) -> set[str]:
    """The string literals inside the module-level value assigned to ``name``."""
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(
            node, ast.AnnAssign) else []
        if any(isinstance(t, ast.Name) and t.id == name for t in targets):
            return {n.value for n in ast.walk(node.value) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return set()


def test_every_check_status_reason_and_sd_jwt_refusal_code_names_a_mutant_in_the_harness() -> None:
    assert HARNESS.is_file(), "the mutation harness of the agent credential guards"
    spec = importlib.util.spec_from_file_location("mutation_check_agent_credential", HARNESS)
    assert spec is not None and spec.loader is not None
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    # The guards come from the committed sources by their syntax, so a new guard without a mutant fails here.
    reader = SRC / "adapters" / "agent_credential.py"
    absence = _assigned(reader, "ABSENCE_ORDER")
    unavailable = {n.value for n in ast.walk(ast.parse(reader.read_text(encoding="utf-8")))
                   if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.endswith("_unavailable")}
    assert absence and unavailable <= absence, sorted(unavailable - absence)
    status = _literals_at(SRC / "status_list.py", {"Outcome": 1}) | _assigned(SRC / "status_list.py",
                                                                             "_STATUS_REFUSED")
    codes = _literals_at(SRC / "sd_jwt.py", {"_refuse": 0, "_canonical": 1, "_json": 1, "parse_jws": 1})
    guards = ({f"check:{c}" for c in _assigned(reader, "CHECKS")} | {f"absent:{r}" for r in absence}
              | {f"status:{r}" for r in status} | {f"sd_jwt:{c}" for c in codes})
    named = {m.guard for m in harness.MUTATIONS}
    assert not guards - named, sorted(guards - named)
    assert not {g for g in named if not g.startswith("rule:")} - guards, "a mutant names a guard the code lacks"
    names = [m.name for m in harness.MUTATIONS]
    assert len(set(names)) == len(names) and not any(ch.isspace() for n in names for ch in n)
    tests = {node.name for file in ("test_sd_jwt.py", "test_status_list.py", "test_agent_credential.py")
             for node in ast.walk(ast.parse((ROOT / "tests" / file).read_text(encoding="utf-8")))
             if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")}
    this = "test_every_check_status_reason_and_sd_jwt_refusal_code_names_a_mutant_in_the_harness"
    for mutant in harness.MUTATIONS:
        assert mutant.killer in tests and mutant.killer != this, mutant.name
    killers = {m.killer for m in harness.MUTATIONS}
    assert not set(KILLING_ROWS) - killers, sorted(set(KILLING_ROWS) - killers)
