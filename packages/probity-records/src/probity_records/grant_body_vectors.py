"""Conformance vectors for the grant body grammar (``grants.validate_body``) and for the per-call check.

``bodies()`` gives ``{"id", "description", "body", "expected"}``: ``expected`` is null for a body every verifier
admits, or the refusal code ``validate_body`` names (the TypeScript verifier's ``bodyProblem`` names the same). One
case per axis (tools, approval level, argument and context constraints, conditions, quorum, depth, context, budget,
issuer key, the order of the axes), plus every input on which the two verifiers once disagreed.

``calls()`` gives ``{"id", "description", "chain", "roots", "tool", "args", "ctx", "at", "expected"}``, ``expected``
being ``{"decision", "reason"}`` of ``verify_grant_allow``: tool names a JavaScript object inherits, and the order in
which several failing members are judged. A call case may carry its inputs as the bytes a verifier receives instead:
``argsB64`` (the call's argument bytes, read with ``call_args_of``) in place of ``args``, and ``chainB64`` (each grant
record's bytes, read with ``admitted_loads``) in place of ``chain``. Both readers run jcs-admit first, so such a case's
``expected`` is ``{"refused": code}`` when admission refuses the bytes. ``received()`` is the one reading of a case.

The JSON is written with ``json.dumps``, not canonicalised, so ``1.0`` stays a float: read it with a parser that keeps
that distinction (``parsePy`` in the TypeScript verifier).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .core import JsonRefused, Signer, _b64, admitted_loads, call_args_of
from .grants import issue_grant, raw_public
from .possession import cnf_for_signer

NB, EXP, AT = "2026-01-01T00:00:00Z", "2099-12-31T00:00:00Z", "2026-06-01T00:00:00Z"


def _key(name: str) -> Signer:
    return Signer(Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"probity-grant-body/{name}".encode()).digest()))


ROOT, AGENT, OPS = _key("root"), _key("agent"), _key("ops")
TOOLS: dict[str, Any] = {"refund": {"approval": "none", "when": ["args.amount_cents < 3000 || args.currency == 'USD'"],
                                    "args": {"amount_cents": {"type": "range", "min": 1, "max": 4000},
                                             "currency": {"type": "one_of", "values": ["USD", "EUR"]}}}}
QUORUM = {"approvers": {"ops": raw_public(OPS)}, "policyId": "pay", "proposerBound": True, "threshold": 1}


def base() -> dict[str, Any]:
    """A well-formed root grant body with a context, a budget and a condition."""
    body: dict[str, Any] = issue_grant(ROOT, grant_id="g-root", holder_key=raw_public(AGENT), cnf=cnf_for_signer(AGENT),
                       tools=copy.deepcopy(TOOLS), not_before=NB, expires_at=EXP, max_depth=1,
                       context={"workflowId": {"type": "pattern", "pattern": "refunds-*"}},
                       budget={"uses": 5, "spend": {"arg": "amount_cents", "max": 10000}})["body"]
    return body


def _with(**members: Any) -> dict[str, Any]:
    body = base()
    for name, value in members.items():
        if value is _DROP:
            del body[name]
        else:
            body[name] = value
    return body


_DROP = object()


def _arg(constraint: Any) -> dict[str, Any]:
    body = base()
    body["tools"]["refund"]["args"]["amount_cents"] = constraint
    return body


def _tool(**members: Any) -> dict[str, Any]:
    body = base()
    spec = body["tools"]["refund"]
    for name, value in members.items():
        if value is _DROP:
            del spec[name]
        else:
            spec[name] = value
    return body


def _when(expr: Any) -> dict[str, Any]:
    return _tool(when=[expr])


def _budget(budget: Any) -> dict[str, Any]:
    return _with(budget=budget)


def nested(kind: str, depth: int, leaf: Any = None) -> Any:
    """A constraint whose innermost member sits at ``depth`` (the outermost is at 1): ``depth - 1`` ``kind``
    constraints (``all``, ``any`` or ``not``) around ``leaf`` (a range by default). Built without recursion, so a
    test can build one far deeper than any reader may recurse."""
    c: Any = {"type": "range", "min": 1} if leaf is None else leaf
    for _ in range(depth - 1):
        c = {"type": "not", "of": c} if kind == "not" else {"type": kind, "of": [c]}
    return c


ARG = "grant_arg_constraint_invalid:refund.amount_cents:"
WHEN = "grant_when_invalid:refund.0:"
QUORUM_BAD = "grant_quorum_invalid:refund:"
SPEC = {"args": {}, "approval": "none"}


def bodies() -> list[dict[str, Any]]:
    loose_key = base()["issuerKey"][:-2] + "B="  # the unused low bits of the last digit set: decodes, not canonical
    cases: list[tuple[str, str, dict[str, Any], str | None]] = [
        ("GB01", "a well-formed body", base(), None),
        ("GB02", "no tools member", _with(tools=_DROP), "grant_tools_empty"),
        ("GB03", "an empty tools object", _with(tools={}), "grant_tools_empty"),
        ("GB04", "a tool entry that is not an object", _with(tools={"refund": ["args"]}), "grant_tool_shape:refund"),
        ("GB05", "a tool entry with no args object", _tool(args=_DROP), "grant_tool_shape:refund"),
        ("GB06", "an approval level outside none and required", _tool(approval="maybe"),
         "grant_approval_level:refund"),
        ("GB07", "a null approval level, which a reader that defaults null to none would admit", _tool(approval=None),
         "grant_approval_level:refund"),
        ("GB08", "an argument constraint of unknown type", _arg({"type": "money"}), ARG + "constraint_unknown"),
        ("GB09", "a constraint type written as a one-element list, which JavaScript's in operator reads as its text",
         _arg({"type": ["range"], "min": 1}), ARG + "constraint_unknown"),
        ("GB10", "a constraint type that names an inherited JavaScript property", _arg({"type": "toString"}),
         ARG + "constraint_unknown"),
        ("GB11", "an exact constraint with no value", _arg({"type": "exact"}), ARG + "constraint_member_missing:exact.value"),
        ("GB12", "a range with neither bound", _arg({"type": "range"}), ARG + "constraint_range_unbounded"),
        ("GB13", "a range whose min is text", _arg({"type": "range", "min": "1"}),
         ARG + "constraint_member_invalid:range.min"),
        ("GB14", "a one_of whose values is text, which Python would search as a substring",
         _arg({"type": "one_of", "values": "USD"}), ARG + "constraint_member_invalid:one_of.values"),
        ("GB15", "a regex that does not compile", _arg({"type": "regex", "regex": "("}), ARG + "constraint_regex_invalid"),
        ("GB16", "a cidr network with host bits set", _arg({"type": "cidr", "network": "10.0.0.1/8"}),
         ARG + "constraint_cidr_invalid"),
        ("GB17", "a cidr network written as a number, not text",
         _arg({"type": "cidr", "network": 5}), ARG + "constraint_member_invalid:cidr.network"),
        ("GB18", "a cel constraint that does not parse", _arg({"type": "cel", "expr": "value =="}),
         ARG + "cel_syntax_invalid"),
        ("GB19", "a defect inside an all constraint", _arg({"type": "all", "of": [{"type": "range", "min": 1}, {"type": "range"}]}),
         ARG + "constraint_range_unbounded"),
        ("GB20", "an all constraint over an empty list", _arg({"type": "all", "of": []}),
         ARG + "constraint_member_invalid:all.of"),
        ("GB21", "a url_pattern whose hosts list holds a number",
         _arg({"type": "url_pattern", "schemes": ["https"], "hosts": [443]}),
         ARG + "constraint_member_invalid:url_pattern.hosts"),
        ("GB22", "conditions that are not a list", _tool(when="args.amount_cents < 3000"), "grant_when_shape:refund"),
        ("GB23", "a condition that does not parse", _when("args.amount_cents <"), WHEN + "cel_syntax_invalid"),
        ("GB24", "a condition of only whitespace", _when(" \t\n"), WHEN + "cel_expression_empty"),
        ("GB25", "a has() over a variable, not a field: cel-cpp's parser refuses it", _when("has(args)"),
         WHEN + "cel_syntax_invalid"),
        ("GB26", "an integer literal beyond the signed 64-bit range", _when("args.amount_cents < 9223372036854775808"),
         WHEN + "cel_syntax_invalid"),
        ("GB27", "an unknown string escape", _when("args.currency == '\\z'"), WHEN + "cel_syntax_invalid"),
        ("GB28", "a one-digit octal escape", _when("args.currency == '\\0'"), WHEN + "cel_syntax_invalid"),
        ("GB29", "a \\u escape inside a bytes literal", _when("b'\\u00e9' == b''"), WHEN + "cel_syntax_invalid"),
        ("GB30", "a condition that ends in a comment with no newline: it parses", _when("args.amount_cents < 3000 // cap"),
         None),
        ("GB31", "a condition that parses but does not type-check: a verifier judges syntax only, and it never holds",
         _when("1 + 'a' == 2"), None),
        ("GB32", "a raw string keeps its backslash: it parses", _when("args.currency == r'\\z'"), None),
        ("GB65", "a condition holding a lone surrogate, which has no UTF-8 form", _when("args.currency == '\ud800'"),
         WHEN + "cel_syntax_invalid"),
        ("GB33", "a quorum that is not an object", _tool(approval="required", quorum=["ops"]),
         QUORUM_BAD + "quorum_policy_shape"),
        ("GB34", "a quorum threshold above its approver count", _tool(approval="required", quorum={**QUORUM, "threshold": 2}),
         QUORUM_BAD + "quorum_threshold_out_of_range"),
        ("GB35", "a quorum role written as a list", _tool(approval="required",
                                                         quorum={**QUORUM, "roles": {"finance": ["ops"]}}),
         QUORUM_BAD + "quorum_role_invalid:finance"),
        ("GB36", "a quorum approver whose key is a number", _tool(approval="required",
                                                                quorum={**QUORUM, "approvers": {"ops": 7}}),
         QUORUM_BAD + "quorum_approver_key_shape"),
        ("GB37", "a quorum that does not bind the proposer",
         _tool(approval="required", quorum={k: v for k, v in QUORUM.items() if k != "proposerBound"}),
         "grant_quorum_must_bind_proposer:refund"),
        ("GB38", "a quorum on a tool that requires no approval", _tool(quorum=QUORUM),
         "grant_quorum_without_required_approval:refund"),
        ("GB39", "two malformed tools written z before a: the first in code point order is named",
         _with(tools={"zeta": ["x"], "alpha": ["x"]}), "grant_tool_shape:alpha"),
        ("GB40", "two malformed tools, U+FFFF and U+1F600: code point order, not UTF-16 order, names U+FFFF first",
         _with(tools={"\U0001F600": ["x"], "￿": ["x"]}), "grant_tool_shape:￿"),
        ("GB41", "two malformed arguments written z before a",
         _tool(args={"zeta": {"type": "range"}, "alpha": {"type": "money"}}),
         "grant_arg_constraint_invalid:refund.alpha:constraint_unknown"),
        ("GB42", "no maxDepth", _with(maxDepth=_DROP), "grant_max_depth"),
        ("GB43", "a negative maxDepth", _with(maxDepth=-1), "grant_max_depth"),
        ("GB44", "a maxDepth written as a float", _with(maxDepth=1.0), "grant_max_depth"),
        ("GB45", "a maxDepth that is a boolean", _with(maxDepth=True), "grant_max_depth"),
        ("GB46", "no context member", _with(context=_DROP), "grant_context_shape"),
        ("GB47", "a context that is a list", _with(context=[]), "grant_context_shape"),
        ("GB48", "a malformed context constraint", _with(context={"workflowId": {"type": "glob"}}),
         "grant_context_constraint_invalid:workflowId:constraint_unknown"),
        ("GB49", "an empty budget", _budget({}), "grant_budget_shape"),
        ("GB50", "a budget with a member outside uses and spend", _budget({"uses": 2, "calls": 1}), "grant_budget_shape"),
        ("GB51", "a negative use count", _budget({"uses": -1}), "grant_budget_uses"),
        ("GB52", "a use count written as a float", _budget({"uses": 2.0}), "grant_budget_uses"),
        ("GB53", "a spend with no max", _budget({"spend": {"arg": "amount_cents"}}), "grant_budget_spend"),
        ("GB54", "a null spend, which narrowing and spend counting would read as an object", _budget({"spend": None}),
         "grant_budget_spend"),
        ("GB55", "a spend max that is a boolean", _budget({"spend": {"arg": "amount_cents", "max": True}}),
         "grant_budget_spend"),
        ("GB56", "a null budget is no budget", _budget(None), None),
        ("GB57", "no issuerKey", _with(issuerKey=_DROP), "grant_issuer_key_invalid"),
        ("GB58", "an issuerKey in non-canonical base64", _with(issuerKey=loose_key), "grant_issuer_key_invalid"),
        ("GB59", "an issuerKey of 31 bytes", _with(issuerKey=_b64(bytes(31))), "grant_issuer_key_invalid"),
        ("GB60", "a malformed budget and a sponsor with no review date: the budget is judged first",
         _with(budget={}, sponsor={"issuer": "https://idp.example.com", "subject": "ops"}), "grant_budget_shape"),
        ("GB61", "a malformed tool and a malformed budget: the tools are judged first",
         _with(tools={"refund": []}, budget={}), "grant_tool_shape:refund"),
        ("GB62", "a cidr network in netmask notation, which grammar/ip-address.json does not write",
         _arg({"type": "cidr", "network": "10.0.0.0/255.0.0.0"}), ARG + "constraint_cidr_invalid"),
        ("GB63", "a cidr network with a zone index", _arg({"type": "cidr", "network": "fe80::%1/64"}),
         ARG + "constraint_cidr_invalid"),
        ("GB64", "a cidr prefix length with a leading zero", _arg({"type": "cidr", "network": "10.0.0.0/08"}),
         ARG + "constraint_cidr_invalid"),
        ("GBN1", "an argument constraint nested in not constraints to the deepest admitted depth, 32",
         _arg(nested("not", 32)), None),
        ("GBN2", "an argument constraint one not deeper than the bound: the not at depth 32 is refused",
         _arg(nested("not", 33)), ARG + "constraint_member_invalid:not.of"),
        ("GBN3", "an argument constraint one all deeper than the bound", _arg(nested("all", 33)),
         ARG + "constraint_member_invalid:all.of"),
        ("GBN4", "a context constraint one any deeper than the bound", _with(context={"workflowId": nested("any", 33)}),
         "grant_context_constraint_invalid:workflowId:constraint_member_invalid:any.of"),
        ("GBN5", "a malformed constraint below the bound: the bound is named, not the defect under it",
         _arg(nested("not", 33, leaf=5)), ARG + "constraint_member_invalid:not.of"),
        ("GBN6", "a malformed constraint at the deepest admitted depth names its own defect",
         _arg(nested("all", 32, leaf={"type": "range"})), ARG + "constraint_range_unbounded"),
        ("GBR1", "a regex constraint that names a Unicode property, which the pinned I-Regexp tables read",
         _arg({"type": "regex", "regex": "\\p{Lu}[\\p{Nd}-]*"}), None),
        ("GBR2", "a regex constraint with \\d, which a host engine reads and I-Regexp does not",
         _arg({"type": "regex", "regex": "a\\d"}), ARG + "constraint_regex_invalid"),
        ("GBR3", "a regex constraint with a property that RFC 9485 does not list (Cs)",
         _arg({"type": "regex", "regex": "\\p{Cs}"}), ARG + "constraint_regex_invalid"),
        ("GBR4", "a regex constraint with a named group", _arg({"type": "regex", "regex": "(?P<n>a)"}),
         ARG + "constraint_regex_invalid"),
        ("GBR5", "a regex under not with the anchors of a host engine: refused, never read as characters",
         _arg({"type": "not", "of": {"type": "regex", "regex": "^rm .*$"}}), ARG + "constraint_regex_invalid"),
    ]
    return [{"id": vid, "description": d, "body": body, "expected": expected} for vid, d, body, expected in cases]


def calls() -> list[dict[str, Any]]:
    signed = issue_grant(ROOT, grant_id="g-call", holder_key=raw_public(AGENT), cnf=cnf_for_signer(AGENT),
                         tools={"refund": {"args": {"zeta": {"type": "exact", "value": 1},
                                                    "alpha": {"type": "exact", "value": 1}}}},
                         not_before=NB, expires_at=EXP,
                         context={"zone": {"type": "exact", "value": "z"}, "area": {"type": "exact", "value": "a"}})
    chain, roots = [signed], [ROOT.key_id]
    good_ctx = {"zone": "z", "area": "a"}
    cases = [
        ("GC01", "a call every member admits", "refund", {"zeta": 1, "alpha": 1}, good_ctx, ("allow", "ok")),
        ("GC02", "a tool named constructor, which every JavaScript object inherits", "constructor", {}, good_ctx,
         ("deny", "tool_not_granted")),
        ("GC03", "a tool named __proto__", "__proto__", {}, good_ctx, ("deny", "tool_not_granted")),
        ("GC04", "two arguments outside their constraints, written z before a: a is named",
         "refund", {"zeta": 2, "alpha": 2}, good_ctx, ("deny", "constraint_violation:alpha")),
        ("GC05", "two context keys outside their constraints: area is named", "refund", {"zeta": 1, "alpha": 1},
         {"zone": "x", "area": "x"}, ("deny", "context_violation:area")),
    ]
    from .grants import verify_grant_allow

    letters = issue_grant(ROOT, grant_id="g-call-rx", holder_key=raw_public(AGENT), cnf=cnf_for_signer(AGENT),
                          tools={"label": {"args": {"name": {"type": "regex", "regex": "\\p{Lu}\\p{Ll}*"}}}},
                          not_before=NB, expires_at=EXP, context={})
    rx_chain, rx_roots = [letters], [ROOT.key_id]
    rx_cases = [
        ("GCR1", "a regex constraint over an astral capital letter (U+1D400) with lowercase after it", "label",
         {"name": "\U0001d400bc"}, ("allow", "ok")),
        ("GCR2", "a regex constraint over a capital letter that only Unicode 18.0.0 names (U+A7DD)", "label",
         {"name": "\ua7dd"}, ("allow", "ok")),
        ("GCR3", "a regex constraint over a Cyrillic capital letter that CPython reads as unassigned (U+1C89)", "label",
         {"name": "\u1c89"}, ("allow", "ok")),
        ("GCR4", "a regex constraint over text that starts in lowercase", "label", {"name": "abc"},
         ("deny", "constraint_violation:name")),
        ("GCR5", "a regex constraint over a value that is not text", "label", {"name": 7},
         ("deny", "constraint_violation:name")),
    ]
    def b64(text: str) -> str:
        return base64.b64encode(text.encode("utf-8", "surrogatepass")).decode("ascii")

    grant_text = json.dumps(letters, ensure_ascii=True, separators=(",", ":"))  # every non-ASCII code point escaped
    bad_regex = json.loads(grant_text)
    bad_regex["body"]["tools"]["label"]["args"]["name"]["regex"] = "\ud800\\p{Ll}*"
    received_cases = [
        ("GCR6", "the argument bytes hold U+1D400 as raw UTF-8", None, '{"name":"\U0001d400bc"}'),
        ("GCR7", "the argument bytes hold U+1D400 as an escaped surrogate pair: the same value as GCR6", None,
         '{"name":"\\ud835\\udc00bc"}'),
        ("GCR8", "the argument bytes hold an escaped lone high surrogate: refused at admission", None,
         '{"name":"\\ud835"}'),
        ("GCR9", "the argument bytes hold an escaped lone low surrogate after a capital: refused at admission", None,
         '{"name":"A\\udc00"}'),
        ("GCR10", "the grant record as received bytes, every non-ASCII code point escaped: admitted", [grant_text],
         '{"name":"\\ud835\\udc00bc"}'),
        ("GCR11", "a grant record whose regex text holds an escaped lone surrogate: refused at admission",
         [json.dumps(bad_regex, ensure_ascii=True, separators=(",", ":"))], '{"name":"Ab"}'),
    ]
    out = []
    for vid, description, chain_texts, args_text in received_cases:
        case: dict[str, Any] = {"id": vid, "description": description, "roots": rx_roots, "tool": "label",
                                "argsB64": b64(args_text), "ctx": {}, "at": AT}
        case |= {"chainB64": [b64(t) for t in chain_texts]} if chain_texts else {"chain": rx_chain}
        case["expected"] = judge_received(case)
        out.append(case)
    expected_received = {"GCR6": ALLOW, "GCR7": ALLOW, "GCR8": REFUSED_SCALAR, "GCR9": REFUSED_SCALAR,
                         "GCR10": ALLOW, "GCR11": REFUSED_SCALAR}
    assert {c["id"]: c["expected"] for c in out} == expected_received, out
    for vid, description, tool, args, (decision, reason) in rx_cases:
        got = verify_grant_allow(rx_chain, tool, args, AT, set(rx_roots), ctx={})
        assert (got["decision"], got["reason"]) == (decision, reason), (vid, got)
        out.append({"id": vid, "description": description, "chain": rx_chain, "roots": rx_roots, "tool": tool,
                    "args": args, "ctx": {}, "at": AT, "expected": {"decision": decision, "reason": reason}})
    for vid, description, tool, args, ctx, (decision, reason) in cases:
        got = verify_grant_allow(chain, tool, args, AT, set(roots), ctx=ctx)
        assert (got["decision"], got["reason"]) == (decision, reason), (vid, got)
        out.append({"id": vid, "description": description, "chain": chain, "roots": roots, "tool": tool, "args": args,
                    "ctx": ctx, "at": AT, "expected": {"decision": decision, "reason": reason}})
    return out


ALLOW = {"decision": "allow", "reason": "ok"}
REFUSED_SCALAR = {"refused": "jcs_refused:StringNotScalar"}


def received(case: dict[str, Any]) -> tuple[list[Any], Any]:
    """A call case's grant chain and arguments, read from the received bytes when the case carries them. Raises
    ``JsonRefused`` when jcs-admit refuses the bytes. The TypeScript twin's shared test reads a case the same way."""
    chain = [admitted_loads(base64.b64decode(t, validate=True)) for t in case["chainB64"]] if "chainB64" in case \
        else case["chain"]
    args = call_args_of({"argsB64": case["argsB64"]})[1] if "argsB64" in case else case["args"]
    return chain, args


def judge_received(case: dict[str, Any]) -> dict[str, str]:
    """``{"decision", "reason"}`` of ``verify_grant_allow`` on the case, or ``{"refused": code}`` from admission."""
    from .grants import verify_grant_allow

    try:
        chain, args = received(case)
    except JsonRefused as exc:
        return {"refused": str(exc)}
    got = verify_grant_allow(chain, case["tool"], args, case["at"], set(case["roots"]), ctx=case["ctx"])
    return {"decision": got["decision"], "reason": got["reason"]}
