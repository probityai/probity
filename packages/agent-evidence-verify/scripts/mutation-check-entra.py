"""Break each Entra rule of idp_log_witness in a copy of the source; its named test must fail.

Each mutation replaces exact snippets (each must occur once) in a copy of src/ and runs one test
function, the mutation's named killer, against that copy. The mutation counts as killed only when
that one test fails (pytest exit 1): a red run of the whole suite would not show which test, if
any, guards the rule. Every killer must first pass on the unmutated copy, or the script exits 2
without a result. A mutation its killer survives is a rule nothing checks, and the script exits 1
naming it. What is protected is the decision and the refusal (a CaseError against a verdict),
never message text.

    python scripts/mutation-check-entra.py             # judge every mutation by its killer
    python scripts/mutation-check-entra.py --discover  # print the first failing test of each
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "src/agent_evidence_verify/adapters/idp_log_witness.py"
TESTS = "tests/test_idp_log_witness_entra.py"

#: (name, killer test function, [(old, new), ...])
MUTATIONS: list[tuple[str, str, list[tuple[str, str]]]] = [
    # The kind of a row: a nonempty array of distinct defined values, by member presence.
    ("empty-types-accepted", "test_the_empty_set_is_no_user_kind",
     [("isinstance(value, list) and value and", "isinstance(value, list) and")]),
    ("null-types-read-as-user", "test_a_beta_row_that_names_no_tenant_never_backs_a_record",
     [("    if not (isinstance(value, list)",
       '    if value is None:\n        return "user"\n    if not (isinstance(value, list)')]),
    ("repeated-type-accepted", "test_signin_event_types_that_are_no_category_list_refuse",
     [(" and len(set(map(repr, value))) == len(value)", "")]),
    ("empty-string-type-accepted", "test_signin_event_types_that_are_no_category_list_refuse",
     [("isinstance(v, str) and v in ENTRA_EVENT_TYPES",
       "isinstance(v, str) and (v in ENTRA_EVENT_TYPES or not v)")]),
    ("undefined-type-accepted", "test_signin_event_types_that_are_no_category_list_refuse",
     [("isinstance(v, str) and v in ENTRA_EVENT_TYPES", "isinstance(v, str)")]),
    ("v1-row-accepted", "test_a_row_without_types_refuses_whatever_else_it_carries",
     [('if "signInEventTypes" not in item:', "if False:"),
      ('value = item["signInEventTypes"]',
       'value = item.get("signInEventTypes", ["interactiveUser"])')]),
    ("unknown-kind-reads-user", "test_a_row_of_both_kinds_or_a_future_kind_names_no_subject",
     [('return "app"\n    return None', 'return "app"\n    return "user"')]),
    ("mixed-type-reads-user", "test_a_row_of_both_kinds_or_a_future_kind_names_no_subject",
     [("if types <= ENTRA_USER_TYPES:", "if types & ENTRA_USER_TYPES:")]),
    ("mixed-type-reads-app", "test_a_row_of_both_kinds_or_a_future_kind_names_no_subject",
     [("if types <= ENTRA_APP_TYPES:", "if types & ENTRA_APP_TYPES:")]),
    # The response's context.
    ("v1-context-accepted", "test_an_empty_v1_response_refuses",
     [('parts.path != "/beta/$metadata"',
       'parts.path not in ("/beta/$metadata", "/v1.0/$metadata")')]),
    ("metadata-path-relaxed", "test_a_context_of_another_version_or_shape_refuses",
     [('parts.path != "/beta/$metadata"', 'not parts.path.startswith("/beta/")')]),
    ("missing-context-accepted", "test_a_response_without_its_context_refuses",
     [('if set(document) != {"@odata.context", "value"}:',
       'if not set(document) <= {"@odata.context", "value"}:'),
      ('        _entra_context(document["@odata.context"])\n',
       ('        if "@odata.context" in document:\n'
        '            _entra_context(document["@odata.context"])\n'))]),
    ("context-host-checked", "test_a_beta_context_on_any_host_is_read",
     [('if (parts.scheme != "https" or not parts.netloc',
       ('if (parts.scheme != "https" or not parts.netloc'
        ' or parts.netloc != "graph.microsoft.com"'))]),
    ("column-list-context-accepted", "test_a_context_of_another_version_or_shape_refuses",
     [('parts.fragment != "auditLogs/signIns"',
       'not parts.fragment.startswith("auditLogs/signIns")')]),
    ("http-context-accepted", "test_a_context_of_another_version_or_shape_refuses",
     [('parts.scheme != "https"', 'parts.scheme not in ("https", "http")')]),
    ("context-round-trip-off", "test_a_context_of_another_version_or_shape_refuses",
     [("\n            or urllib.parse.urlunsplit(parts) != value)", ")")]),
    ("context-split-error-escapes", "test_a_context_of_another_version_or_shape_refuses",
     [("    except ValueError as error:\n        raise CaseError(f\"{label}: not a URL\")",
       "    except TypeError as error:\n        raise CaseError(f\"{label}: not a URL\")")]),
    # Every id member is a GUID, an absent form, or a refusal.
    ("non-guid-id-passed", "test_an_unreadable_service_principal_id_refuses",
     [("if value and not _GUID.fullmatch(value):", "if False:")]),
    ("non-string-id-passed", "test_an_unreadable_service_principal_id_refuses",
     [("if not (value is None or isinstance(value, str)):", "if False:")]),
    ("required-guard-off", "test_an_app_id_that_is_no_application_id_is_refused",
     [("        if required:\n", "        if False:\n")]),
    ("blank-appid-accepted", "test_an_app_id_that_is_no_application_id_is_refused",
     [('_entra_guid(item, "appId", label, required=True)',
       '_entra_guid(item, "appId", label, required=False)')]),
    ("blank-id-accepted", "test_a_sign_in_id_that_is_no_guid_or_absent_refuses",
     [('_entra_guid(item, "id", label, required=True)',
       '_entra_guid(item, "id", label, required=False)')]),
    ("nil-id-kept", "test_every_absent_form_of_an_optional_id_is_one_absence",
     [('_ABSENT = (None, "", _NIL_GUID)', '_ABSENT = (None, "")')]),
    ("guid-case-kept", "test_the_case_of_a_guid_carries_nothing",
     [("canonical = value.lower() if value else None", "canonical = value or None")]),
    # Subjects and tenant.
    ("absent-tenant-read-as-pinned", "test_every_absent_form_of_an_optional_id_is_one_absence",
     [("foreign = own is None or own != tenant", "foreign = own is not None and own != tenant")]),
    ("client-stands-in-for-user", "test_the_client_id_never_stands_in_for_a_user",
     [('    if kind == "app":\n', "    if True:\n")]),
    ("appid-is-a-subject", "test_an_application_id_is_never_the_subject_of_an_app_only_sign_in",
     [("subjects = _ids(service)", "subjects = _ids(service, client)")]),
    ("foreign-row-backs", "test_a_sign_in_not_tied_to_the_tenant_leaves_the_record_open",
     [("near = [e for e in near if not e.foreign]", "near = list(near)")]),
    ("foreign-row-dropped", "test_a_sign_in_not_tied_to_the_tenant_leaves_the_record_open",
     [("if any(subject in e.subjects or not e.subjects or not comparable for e in elsewhere):",
       "if False:")]),
    ("foreign-refusal-opens", "test_a_foreign_row_that_cannot_be_the_records_own_is_not_evidence",
     [("elsewhere = [e for e in near if e.foreign and e.issued]",
       "elsewhere = [e for e in near if e.foreign]")]),
    ("foreign-unobserved-dropped",
     "test_an_agent_sign_in_not_tied_to_the_tenant_is_still_reported",
     [("if e.issued and e.agent and start <= e.at <= end",
       "if e.issued and e.agent and not e.foreign and start <= e.at <= end")]),
    # The rest of the reader.
    ("bool-as-success-code", "test_a_malformed_or_partial_export_refuses_without_a_verdict",
     [("if type(code) is not int:", "if not isinstance(code, int):")]),
    ("partial-page-accepted", "test_a_malformed_or_partial_export_refuses_without_a_verdict",
     [('if "@odata.nextLink" in document:', 'if "never" in document:'),
      ('if set(document) != {"@odata.context", "value"}:', "if False:")]),
    ("duplicate-id-accepted", "test_a_row_returned_by_two_queries_refuses_the_merge",
     [("if event.event_id in seen:", "if False:")]),
    ("coverage-gate-off", "test_with_one_type_undeclared_no_missing_entry_is_a_finding",
     [("if not covered:", "if False:")]),
    ("window-margin-off", "test_a_window_that_stops_within_the_skew_leaves_a_missing_entry_open",
     [("if issued_at - window[0] < SKEW or window[1] - issued_at < SKEW:", "if False:")]),
    ("incomparable-subject-called-mismatch",
     "test_a_pairwise_subject_is_never_called_another_subject",
     [("if successes and (not comparable or any(not e.subjects for e in successes)):",
       "if False:")]),
    ("pairwise-refusal-ignored", "test_a_pairwise_subject_with_only_refusals_for_its_client_is_refused",
     [("(subject in e.subjects or not comparable)", "(subject in e.subjects)")]),
    ("every-status-succeeds", "test_a_tampered_export_does_not_back_the_record",
     [("code == 0, agent, classified", "True, agent, classified")]),
    ("one-member-classifies", "test_a_success_that_does_not_say_what_it_is_leaves_the_agents_unknown",
     [('return agent, agent or all(k == "notAgentic" for k in kinds)',
       "return agent, agent or kinds[0] is not None")]),
    ("unknown-enum-classifies",
     "test_a_success_that_does_not_say_what_it_is_leaves_the_agents_unknown",
     [('return agent, agent or all(k == "notAgentic" for k in kinds)',
       "return agent, agent or all(k is not None for k in kinds)")]),
    ("blind-list-reads-pass", "test_a_success_that_does_not_say_what_it_is_leaves_the_agents_unknown",
     [("blind = entra and (", "blind = False and (")]),
    ("any-issuer-host", "test_an_issuer_that_names_no_entra_tenant_refuses",
     [('if reader.derived_identity_provider(issuer) == "entra":', "if True:")]),
    ("declaration-not-required", "test_entra_requires_the_declaration",
     [('if entra != ("export_sign_in_types" in assessment):', "if False:")]),
]


def run(edits: list[tuple[str, str]], selection: list[str], name: str) -> subprocess.CompletedProcess:
    """Run pytest over ``selection`` against a copy of src with ``edits`` applied."""
    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch) / "src"
        shutil.copytree(ROOT / "src", copy)
        target = copy / Path(SOURCE).relative_to("src")
        text = target.read_text(encoding="utf-8")
        for old, new in edits:
            if text.count(old) != 1:
                raise SystemExit(f"mutation-check-entra: snippet for {name!r} occurs "
                                 f"{text.count(old)} times: {old!r}")
            text = text.replace(old, new)
        target.write_text(text, encoding="utf-8")
        env = {**os.environ, "PYTHONPATH": str(copy), "PYTHONDONTWRITEBYTECODE": "1"}
        return subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *selection],
            cwd=ROOT, env=env, capture_output=True, text=True, check=False, timeout=900)


def discover() -> int:
    """Print the first failing test of each mutation over the whole module."""
    for name, killer, edits in MUTATIONS:
        completed = run(edits, ["-x", TESTS], name)
        first = next((line.split()[1] for line in completed.stdout.splitlines()
                      if line.startswith(("FAILED ", "ERROR "))), "-")
        print(f"DISCOVER {name}: rc={completed.returncode} first={first} named={killer}")
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--discover"]:
        return discover()
    if argv:
        raise SystemExit("usage: mutation-check-entra.py [--discover]")
    killers = sorted({killer for _, killer, _ in MUTATIONS})
    control = run([], [f"{TESTS}::{k}" for k in killers], "control")
    if control.returncode != 0:
        print(control.stdout[-4000:])
        print(f"mutation-check-entra: the killers fail on the unmutated copy "
              f"(rc={control.returncode}); nothing measured")
        return 2
    print(f"mutation-check-entra: control green, {len(killers)} killers")
    survivors = []
    for name, killer, edits in MUTATIONS:
        completed = run(edits, [f"{TESTS}::{killer}"], name)
        killed = completed.returncode == 1
        print(f"{'killed  ' if killed else 'SURVIVED'}  {name}  by {killer} "
              f"(rc={completed.returncode})", flush=True)
        if not killed:
            survivors.append(name)
    print(f"MUTANTS total={len(MUTATIONS)} survived={len(survivors)} {survivors}")
    return 1 if survivors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
