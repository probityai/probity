"""Break each guard of the agent credential reader in a copy of the source; its named test must fail.

Each mutation replaces one exact snippet (which must occur once) in a copy of src/ and runs one test function, the
mutation's named killer, against that copy. The mutation counts as killed only when that test fails (pytest exit 1).
Every guard the reader, the status list module and the SD-JWT module decide by (each ``agent_credential.CHECKS``
entry, each ``ABSENCE_ORDER`` reason, each status list outcome reason and each SD-JWT refusal code) names at least one
mutation; tests/test_agent_credential.py holds that cover. Every killer must first pass on the unmutated copy, and the
copy must be the package the tests import, or the script exits 2 without a result. A mutation its killer survives is
a rule nothing checks, and the script exits 1 naming it.

    python scripts/mutation-check-agent-credential.py             # judge every mutation by its killer
    python scripts/mutation-check-agent-credential.py --discover  # print the failing tests of each mutation
"""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
FILES = ("test_sd_jwt.py", "test_status_list.py", "test_agent_credential.py")
READER = "adapters/agent_credential.py"
LIST = "status_list.py"
SD = "sd_jwt.py"

# The killers, by the property each test holds.
ENCODING = "test_a_padded_or_standard_alphabet_disclosure_is_refused_not_rehashed"
DUPLICATES = ("test_a_disclosure_listed_twice_a_digest_referenced_twice_an_unused_disclosure_or_one_naming_a_claim_"
              "already_present_is_refused")
SECOND = ("test_an_independent_reader_that_never_imports_sd_jwt_py_reaches_the_same_digests_on_every_case_and_the_"
          "rfc_9901_examples")
RANGE = "test_index_range_bit_widths_and_the_decompressed_size_bound"
STALE = ("test_a_stale_malformed_out_of_range_or_foreign_status_list_a_status_other_than_0_or_a_holder_chosen_"
         "evidence_time_never_reads_valid")
ISSUER_NBF = ("test_a_pinned_list_whose_iss_names_another_issuer_or_whose_nbf_is_after_the_evidence_time_never_reads_"
              "valid")
FOREIGN = ("test_a_list_the_pinned_issuer_did_not_sign_for_this_uri_reads_cannot_tell_whatever_it_holds_and_only_a_"
           "malformed_list_it_signed_for_this_uri_is_refused")
NONCE = "test_a_presentation_whose_kb_jwt_nonce_or_aud_differs_from_the_verifier_request_is_refused"
LIFETIME = "test_lifetime_of_24_hours_admits_and_one_second_more_or_a_fractional_time_is_refused"
ABSENT = "test_an_absent_issuer_key_set_status_list_or_verifier_request_is_not_established"
PLAIN = ("test_a_claim_the_reader_checks_or_any_member_under_status_or_cnf_carried_as_a_disclosure_is_refused_and_an_"
         "absent_status_or_cnf_never_reads_valid")
AUTHORITY = "test_the_credential_alone_never_satisfies_a_payment_mandate_or_raises_a_tier"
TIER = ("test_a_signature_and_key_binding_that_verify_with_a_status_that_cannot_be_established_report_declared_and_"
        "no_decision_reports_verified")
REQUEST = ("test_a_verifier_request_without_its_used_nonce_set_instant_nonce_or_aud_is_not_established_and_a_"
           "malformed_member_is_refused_without_a_verdict")
TYPE = ("test_the_accepted_type_matches_vct_or_one_aka_vcts_member_byte_for_byte_and_a_case_or_unicode_variant_or_a_"
        "malformed_aka_vcts_is_refused")
TYP = ("test_an_issuer_jwt_typ_other_than_exactly_dc_sd_jwt_such_as_vc_sd_jwt_an_application_prefix_or_a_case_variant_"
       "is_refused")
TIER_FOLLOWS = "test_a_verdict_the_kernel_holds_below_supported_reports_no_tier_above_declared_for_any_adapter"
TOKEN = "test_a_list_token_at_the_16_mib_bound_is_read_and_one_byte_more_reads_cannot_tell_before_any_parse"
STRUCTURE = ("test_no_module_but_the_kernel_registry_reaches_the_agent_credential_reader_so_no_authority_reader_"
             "consumes_it")
HEADER = "test_a_kb_jwt_whose_header_names_a_key_is_judged_by_the_cnf_key_alone"
CORE = "core.py"
PAYMENT = "adapters/payment_mandate.py"


class Mutation(NamedTuple):
    """``guard`` is check:, absent:, status:, sd_jwt: or rule:; ``source`` is relative to src/agent_evidence_verify."""

    guard: str
    name: str
    source: str
    killer: str
    old: str
    new: str


M = Mutation
MUTATIONS: list[Mutation] = [
    # The reader's checks, in the order of CHECKS.
    M("check:presentation_malformed", "unparsed-presentation-reads-unknown", READER, TIER,
      'raise _Stop("presentation_malformed", exc.code) from exc',
      'raise _Stop("presentation_malformed", exc.code, "not_established") from exc'),
    M("check:credential_typ", "typ-compared-without-case", READER, TYP,
      'if presentation.issuer_jwt.header.get("typ") != CREDENTIAL_TYP:',
      'if str(presentation.issuer_jwt.header.get("typ")).lower() != CREDENTIAL_TYP:'),
    M("check:issuer_signature", "issuer-signature-unchecked", READER, PLAIN,
      "if not sd_jwt.verify_jws(presentation.issuer_jwt, keys):", "if False:"),
    M("check:disclosures", "plain-claims-disclosable", READER, PLAIN,
      "                                    sd_jwt.PLAIN_VC_CLAIMS)", "                                    frozenset())"),
    M("check:issuer_mismatch", "issuer-unpinned", READER, PLAIN, 'if claims.get("iss") != issuer:', "if False:"),
    M("check:vct_mismatch", "type-unmatched", READER, TYPE, "if accepted != vct and accepted not in aka:", "if False:"),
    M("check:time_malformed", "credential-time-unchecked", READER, LIFETIME,
      "if iat is None or exp is None or nbf is None:", "if iat is None:"),
    M("check:lifetime_over_24_hours", "lifetime-unbounded", READER, LIFETIME,
      "if exp <= iat or exp - iat > MAX_LIFETIME:", "if exp <= iat:"),
    M("check:credential_not_in_force", "nbf-ignored", READER, LIFETIME,
      "if at < max(iat, nbf) or at >= exp:", "if at >= exp:"),
    M("check:cnf", "cnf-presence-unchecked", READER, PLAIN, 'if "cnf" not in claims:', "if False:"),
    M("check:key_binding", "key-binding-failure-reads-unknown", READER, NONCE,
      'raise _Stop("key_binding" if exc.code != "cnf_malformed" else "cnf", exc.code) from exc',
      'raise _Stop("key_binding" if exc.code != "cnf_malformed" else "cnf", exc.code, "not_established") from exc'),
    M("check:kb_nonce_mismatch", "kb-nonce-unchecked", READER, NONCE, "if bound_claims.nonce != nonce:", "if False:"),
    M("check:kb_aud_mismatch", "kb-aud-unchecked", READER, NONCE, "if bound_claims.aud != aud:", "if False:"),
    M("check:kb_nonce_replayed", "replay-unchecked", READER, NONCE, "if bound_claims.nonce in used:", "if False:"),
    M("check:kb_iat_outside_window", "kb-iat-window-widened", READER, NONCE,
      "if not at - KB_IAT_WINDOW <= bound_claims.iat <= at:",
      "if not at - KB_IAT_WINDOW - 1 <= bound_claims.iat <= at:"),
    M("check:status_absent", "status-presence-unchecked", READER, PLAIN, 'if "status" not in claims:', "if False:"),
    M("check:status", "revoked-reads-in-force", READER, AUTHORITY,
      "if outcome.state == status_list.REFUSED:", "if False:"),
    # The absence order: the first input the relying party did not give names the reason.
    M("absent:presentation_unavailable", "absent-presentation-misnamed", READER, ABSENT,
      'return absent("presentation_unavailable")', 'return absent("issuer_key_set_unavailable")'),
    M("absent:issuer_key_set_unavailable", "empty-key-set-read", READER, ABSENT,
      "if pins is None or not pins[1]:", "if pins is None:"),
    M("absent:verifier_request_unavailable", "absent-nonce-or-aud-read", READER, REQUEST,
      "if request is None or request.nonce is None or request.aud is None:", "if request is None:"),
    M("absent:evidence_time_unavailable", "absent-instant-read", READER, REQUEST,
      "if request.at is None:", "if False:"),
    M("absent:used_nonces_unavailable", "absent-replay-store-read", READER, REQUEST,
      "if request.used_nonces is None:", "if False:"),
    M("absent:status_list_unavailable", "absent-status-list-read", READER, ABSENT,
      "if status_raw is None:", "if False:"),
    # The reader's other rules.
    M("rule:no-tier-between-declared-and-credentialed", "status-unknown-reads-verified", READER, TIER,
      '    if verdict == "supported":\n        scope["evidence_tier"] = "credentialed"\n',
      ('    if verdict == "supported":\n        scope["evidence_tier"] = "credentialed"\n'
       '    elif last == "status":\n        scope["evidence_tier"] = "verified"\n')),
    M("rule:presented-type-recorded", "presented-type-dropped", READER, TYPE,
      'if isinstance(claims.get("vct"), str):', "if False:"),
    M("rule:presented-type-only-after-checks", "unchecked-type-recorded", READER, TYPE,
      "            presentation = sd_jwt.parse(text)\n",
      ("            presentation = sd_jwt.parse(text)\n"
       '            presented = presentation.issuer_jwt.payload.get("vct")\n')),
    M("rule:a-null-nbf-is-malformed", "null-nbf-read-as-absent", READER, LIFETIME,
      'if "nbf" in claims else iat', 'if claims.get("nbf") is not None else iat'),
    M("rule:request-members-closed", "unknown-request-member-read", READER, REQUEST,
      "if not isinstance(value, dict) or not set(value) <= _REQUEST_MEMBERS:", "if not isinstance(value, dict):"),
    M("rule:used-nonces-non-empty", "empty-used-nonce-read", READER, REQUEST,
      "all(isinstance(n, str) and n for n in used)", "all(isinstance(n, str) for n in used)"),
    M("rule:status-cannot-tell-not-established", "status-unknown-reads-supported", READER, TIER,
      "if outcome.state == status_list.CANNOT_TELL:", "if False:"),
    M("rule:status-reference-malformed", "malformed-reference-uncaught", READER, TIER,
      "except (TypeError, ValueError) as exc:", "except TypeError as exc:"),
    # Every other stop site of the reader (the cover row needs a mutant at each one).
    M("check:vct_mismatch", "vct-not-a-string-read", READER, TYPE,
      "if not isinstance(vct, str) or not vct:", "if False:"),
    M("check:vct_mismatch", "aka-vcts-shape-unchecked", READER, TYPE,
      'if "aka_vcts" in claims and (not isinstance(aka, list) or not aka or vct in aka',
      'if "aka_vcts" in claims and False and (not isinstance(aka, list) or not aka or vct in aka'),
    M("check:vct_mismatch", "vct-integrity-unchecked", READER, TYPE,
      'if "vct#integrity" in claims and not isinstance(claims["vct#integrity"], str):', "if False:"),
    M("check:disclosures", "disclosure-refusal-reads-unknown", READER, TIER,
      'raise _Stop("disclosures", exc.code) from exc',
      'raise _Stop("disclosures", exc.code, "not_established") from exc'),
    # The kernel: the tier follows the final verdict, for every adapter.
    M("rule:kernel-cap-lowers-tier", "kernel-cap-keeps-tier", CORE, TIER_FOLLOWS,
      '        scope["evidence_tier"] = "declared"\n', "        pass\n"),
    M("rule:adapter-tier-envelope-checked", "adapter-tier-envelope-unchecked", CORE, TIER_FOLLOWS,
      "if _tier_breaks_envelope(result):", "if False:"),
    M("rule:one-lowering-point", "operator-cap-bypasses-lowering", CORE, TIER_FOLLOWS,
      '_hold_below_supported(result, "trust_root_operator_held", check)',
      'result.update(decision="not_established", reason="trust_root_operator_held")'),
    # Identity reaches no authority reader.
    M("rule:identity-reaches-no-authority-reader", "payment-reader-imports-identity", PAYMENT, STRUCTURE,
      "from .. import evmsig\n", "from .. import evmsig\nfrom . import agent_credential as _identity  # noqa: F401\n"),
    # The status list outcomes.
    M("status:status_list_unavailable", "no-list-reads-valid", LIST, STALE,
      'return Outcome(CANNOT_TELL, "status_list_unavailable")', 'return Outcome(VALID, "status_list_unavailable")'),
    M("status:evidence_time_unavailable", "fractional-instant-read", LIST, STALE,
      "if whole_seconds(at) is None:", "if at is None:"),
    M("status:status_list_unreadable", "unreadable-list-refused", LIST, STALE,
      '    except SdJwtError:\n        return Outcome(CANNOT_TELL, "status_list_unreadable")',
      '    except SdJwtError:\n        return Outcome(REFUSED, "status_list_unreadable")'),
    M("status:status_list_typ", "list-typ-without-case", LIST, FOREIGN,
      'if jws.header.get("typ") != "statuslist+jwt":', 'if str(jws.header.get("typ")).lower() != "statuslist+jwt":'),
    M("status:status_list_signature", "list-signature-unchecked", LIST, STALE,
      "if not verify_jws(jws, keys, ALGORITHMS):", "if False:"),
    M("status:status_list_subject", "list-subject-without-case", LIST, FOREIGN,
      'if claims.get("sub") != ref.uri:', 'if str(claims.get("sub")).lower() != ref.uri.lower():'),
    M("status:status_list_issuer", "list-issuer-unchecked", LIST, ISSUER_NBF,
      'if "iss" in claims and claims["iss"] != issuer:', "if False:"),
    M("status:status_list_malformed", "ttl-zero-read", LIST, STALE,
      "if has_ttl and (ttl is None or ttl == 0):", "if has_ttl and ttl is None:"),
    M("status:status_list_window_absent", "no-window-reads-current", LIST, STALE,
      'return Outcome(CANNOT_TELL, "status_list_window_absent")', "return None"),
    M("status:status_list_stale", "list-before-iat-read", LIST, STALE,
      "if at < iat or (nbf is not None and at < nbf):", "if nbf is not None and at < nbf:"),
    M("status:status_list_too_large", "over-bound-read-as-malformed", LIST, RANGE,
      'return Outcome(REFUSED, "status_list_too_large")', 'return Outcome(REFUSED, "status_list_malformed")'),
    M("status:status_index_out_of_range", "index-past-list-reads-valid", LIST, RANGE,
      'return Outcome(REFUSED, "status_index_out_of_range")', 'return Outcome(VALID, "status_valid", 0)'),
    M("status:status_valid", "value-3-reads-valid", LIST, STALE, "if value == 0:", "if value in (0, 3):"),
    M("status:status_unknown_value", "unknown-value-refused", LIST, STALE,
      'return Outcome(CANNOT_TELL, "status_unknown_value", value)',
      'return Outcome(REFUSED, "status_unknown_value", value)'),
    M("status:status_invalid", "invalid-unread", LIST, STALE,
      '_STATUS_REFUSED = {1: "status_invalid", 2: "status_suspended"}', '_STATUS_REFUSED = {2: "status_suspended"}'),
    M("status:status_suspended", "suspended-unread", LIST, STALE,
      '_STATUS_REFUSED = {1: "status_invalid", 2: "status_suspended"}', '_STATUS_REFUSED = {1: "status_invalid"}'),
    M("rule:list-token-parse-bound", "list-token-parsed-under-presentation-bound", LIST, TOKEN,
      'parse_jws(token, "status_list_unreadable", max_bytes=MAX_TOKEN_BYTES)',
      'parse_jws(token, "status_list_unreadable", max_bytes=1 << 20)'),
    M("rule:list-token-length-checked", "list-token-length-unchecked", LIST, TOKEN,
      "len(token) > MAX_TOKEN_BYTES", "False"),
    M("rule:list-nbf-whole-seconds", "list-nbf-unchecked", LIST, ISSUER_NBF,
      "if iat is None or (has_exp and exp is None) or (has_nbf and nbf is None):",
      "if iat is None or (has_exp and exp is None):"),
    M("rule:list-nbf-after-the-instant", "list-nbf-ignored", LIST, ISSUER_NBF,
      "if at < iat or (nbf is not None and at < nbf):", "if at < iat:"),
    M("rule:list-ttl-window", "list-ttl-ignored", LIST, STALE,
      "if (ttl is not None and at >= iat + ttl) or (exp is not None and at >= exp):",
      "if exp is not None and at >= exp:"),
    M("rule:bits-an-integer", "boolean-bits-read", LIST, RANGE,
      'type(body.get("bits")) is not int or body["bits"] not in BITS', 'body.get("bits") not in BITS'),
    # The SD-JWT refusal codes.
    M("sd_jwt:serialization_malformed", "whitespace-left-to-the-parts", SD, TIER,
      "if any(ch.isspace() or not ch.isprintable() for ch in text):", "if False:"),
    M("sd_jwt:disclosure_not_canonical", "non-canonical-disclosure-misnamed", SD, ENCODING,
      'raw = _canonical(text, "disclosure_not_canonical")', 'raw = _canonical(text, "disclosure_malformed")'),
    M("sd_jwt:issuer_jwt_malformed", "issuer-jwt-misnamed", SD, ENCODING,
      'issuer_jwt = parse_jws(parts[0], "issuer_jwt_malformed", max_bytes=MAX_PRESENTATION_BYTES)',
      'issuer_jwt = parse_jws(parts[0], "kb_jwt_malformed", max_bytes=MAX_PRESENTATION_BYTES)'),
    M("sd_jwt:disclosure_repeated", "repeated-disclosure-read", SD, DUPLICATES,
      "if len({d.digest for d in disclosures}) != len(disclosures):", "if False:"),
    M("sd_jwt:disclosure_malformed", "empty-salt-read", SD, SECOND,
      "if not isinstance(salt, str) or not salt:", "if not isinstance(salt, str):"),
    M("sd_jwt:sd_alg_unsupported", "any-sd-alg-read", SD, SECOND,
      'if "_sd_alg" in payload and payload["_sd_alg"] != SHA256:', "if False:"),
    M("sd_jwt:digest_malformed", "non-canonical-digest-read-as-decoy", SD, ENCODING,
      'raise _refuse("digest_malformed", "a digest is canonical base64url") from exc', "return value"),
    M("sd_jwt:digest_repeated", "repeated-digest-read", SD, DUPLICATES, "if digest in self.seen:", "if False:"),
    M("sd_jwt:disclosure_kind_mismatch", "element-disclosure-in-sd-read", SD, DUPLICATES,
      "            if found.name is None:\n", "            if False:\n"),
    M("sd_jwt:disclosure_names_plain_claim", "plain-claim-disclosure-read", SD, PLAIN,
      "if top and found.name in self.plain:", "if False:"),
    M("sd_jwt:disclosure_names_present_claim", "present-claim-overwritten", SD, DUPLICATES,
      "if found.name in obj or found.name in out:", "if False:"),
    M("sd_jwt:disclosure_unused", "unused-disclosure-read", SD, DUPLICATES,
      "if walk.used != set(walk.by_digest):", "if False:"),
    M("sd_jwt:cnf_malformed", "private-cnf-misnamed", SD, PLAIN,
      'raise _refuse("cnf_malformed", str(exc)) from exc', 'raise _refuse("kb_jwt_signature", str(exc)) from exc'),
    M("sd_jwt:key_binding_missing", "missing-kb-misnamed", SD, NONCE,
      'raise _refuse("key_binding_missing", "an SD-JWT+KB is required")',
      'raise _refuse("kb_jwt_malformed", "an SD-JWT+KB is required")'),
    M("sd_jwt:kb_jwt_typ", "kb-typ-unchecked", SD, NONCE, 'if kb.header.get("typ") != "kb+jwt":', "if False:"),
    M("sd_jwt:kb_jwt_signature", "kb-signature-unchecked", SD, NONCE,
      "if not verify_jws(kb, [key], algorithms):", "if False:"),
    M("rule:kb-header-key-never-read", "kb-header-key-read", SD, HEADER,
      "if not verify_jws(kb, [key], algorithms):",
      ('if not verify_jws(kb, [key, *([key_from_jwk(kb.header["jwk"])] if isinstance(kb.header.get("jwk"), dict) '
       "else [])], algorithms):")),
    M("sd_jwt:kb_jwt_malformed", "kb-aud-shape-unchecked", SD, NONCE,
      "if iat is None or not isinstance(aud, str) or not isinstance(nonce, str)",
      "if iat is None or not isinstance(nonce, str)"),
    M("sd_jwt:kb_jwt_sd_hash", "sd-hash-unchecked", SD, NONCE, "if bound != sd_hash(presentation):", "if False:"),
]


def _test_file(killer: str) -> str:
    for name in FILES:
        tree = ast.parse((ROOT / "tests" / name).read_text(encoding="utf-8"))
        if any(isinstance(node, ast.FunctionDef) and node.name == killer for node in tree.body):
            return f"tests/{name}"
    raise SystemExit(f"mutation-check-agent-credential: no test function {killer}")


def run(mutation: Mutation | None, selection: list[str]) -> subprocess.CompletedProcess[str]:
    """pytest over ``selection`` against a copy of src with ``mutation`` applied (None: the copy as it is)."""
    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch) / "src"
        shutil.copytree(ROOT / "src", copy)
        env = {**os.environ, "PYTHONPATH": str(copy), "PYTHONDONTWRITEBYTECODE": "1"}
        if mutation is None:
            probe = subprocess.run([sys.executable, "-c", "import agent_evidence_verify as m; print(m.__file__)"],
                                   cwd=ROOT, env=env, capture_output=True, text=True, check=False)
            if not probe.stdout.strip().startswith(str(copy)):
                raise SystemExit(f"mutation-check-agent-credential: the tests import {probe.stdout.strip()!r}, "
                                 f"not the copy under {copy}; nothing measured (exit 2)") from None
        else:
            target = copy / "agent_evidence_verify" / mutation.source
            text = target.read_text(encoding="utf-8")
            if text.count(mutation.old) != 1:
                raise SystemExit(f"mutation-check-agent-credential: the snippet of {mutation.name} occurs "
                                 f"{text.count(mutation.old)} times in {mutation.source}")
            target.write_text(text.replace(mutation.old, mutation.new), encoding="utf-8")
        return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rf", *selection],
                              cwd=ROOT, env=env, capture_output=True, text=True, check=False, timeout=900)


def discover() -> int:
    """Print the failing tests of the three files under each mutation."""
    for mutation in MUTATIONS:
        completed = run(mutation, [f"tests/{name}" for name in FILES])
        failed = sorted({line.split()[1].split("::")[-1] for line in completed.stdout.splitlines()
                         if line.startswith(("FAILED ", "ERROR "))})
        named = "named-killer-fails" if mutation.killer in failed else "NAMED-KILLER-PASSES"
        print(f"DISCOVER {mutation.name} rc={completed.returncode} {named} failed={failed}", flush=True)
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--discover"]:
        return discover()
    if argv:
        raise SystemExit("usage: mutation-check-agent-credential.py [--discover]")
    names = [m.name for m in MUTATIONS]
    if len(set(names)) != len(names):
        raise SystemExit("mutation-check-agent-credential: two mutations share a name")
    killers = sorted({m.killer for m in MUTATIONS})
    ids = {killer: f"{_test_file(killer)}::{killer}" for killer in killers}
    control = run(None, list(ids.values()))
    if control.returncode != 0:
        print(control.stdout[-4000:])
        print(f"mutation-check-agent-credential: the killers fail on the unmutated copy (rc={control.returncode}); "
              "nothing measured")
        return 2
    print(f"mutation-check-agent-credential: control green, {len(killers)} killers", flush=True)
    survivors = []
    for mutation in MUTATIONS:
        completed = run(mutation, [ids[mutation.killer]])
        killed = completed.returncode == 1
        print(f"MUTANT {mutation.name} {'killed' if killed else 'SURVIVED'} (guard {mutation.guard}, "
              f"rc={completed.returncode})", flush=True)
        if not killed:
            survivors.append(mutation.name)
    print(f"{len(MUTATIONS) - len(survivors)} of {len(MUTATIONS)} mutants killed")
    return 1 if survivors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
