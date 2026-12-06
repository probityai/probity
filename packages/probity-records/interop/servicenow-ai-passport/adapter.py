"""The AI Passport conformance suite's three roles, answered by probity_records.

The suite (github.com/ServiceNow/ai-passport, conformance/, Apache-2.0) starts this command once and writes one JSON
request per line; each answer is one JSON line::

    python3 run.py --role verifier  --adapter "python3 <this file>"   # ai_passport.verify
    python3 run.py --role responder --adapter "python3 <this file>"   # ai_passport_responder.answer
    python3 run.py --role caller    --adapter "python3 <this file>"   # passport_check.decide

This file translates the suite's messages into the package's typed inputs and decides nothing itself. A verifier case's
configuration becomes ``Anchors`` (the case's ``trust_anchors``, or its ``issuer`` with ``jwks``), its Passport the bytes
the verifier parses (``passport_text`` as given, ``passport`` serialized), and its revocation answer a ``Response`` read
by the same caller rule. A responder case's ``state`` becomes the issuer's records; the suite marks it a test hook, and
so is this translation.

``translate`` turns a caller case's ``input`` into the ``Observation`` a passport-check/v2 receipt records, so every
case the suite runs is a receipt the rule would have to accept or refuse:

- ``received`` becomes the response as received: the status, the body bytes (``body`` serialized, ``body_text`` as
  given, nothing for a bare status), every ``Cache-Control`` and ``Age`` value. ``{"error": ...}`` is no response.
- the clock is ``input.now``, or the answer's own ``evaluated_at`` where the case sets no clock (the suite then tests
  something other than time). A reused answer was received when it was evaluated; a fresh one when the caller decided.
  The suite models no round trip, so each request is sent at the instant its answer is received.
- ``cache_expired`` is an answer whose lifetime has passed: it is applied one second after its ``max-age`` (60 where
  the case names none) ends, as a reuse.
- the held Passport's issuer, and the issuer whose responder answered, are the case's ``issuer`` members where it has
  them, and the suite's issuer otherwise. The suite's ``previously_applied`` answer came from the same responder, so it
  is recorded as the answering issuer's.
- ``input.asked`` is what was asked; a case that names neither it nor a held Passport asked by identity.

Every value the suite sends is a test input written by its authors, so this file reads it plainly.
"""

from __future__ import annotations

import json
import sys
from typing import Any
from urllib.parse import quote

from probity_records import ai_passport, ai_passport_responder
from probity_records.grants import micros
from probity_records.passport_check import (
    Applied,
    Held,
    Observation,
    Response,
    Unanswered,
    decide,
)

ISSUER = "https://issuer.example.com"
NOW = "2026-10-15T14:03:11Z"
DIGEST = "0" * 64
DEFAULT_MAX_AGE = 60


def _instant(text: Any, fallback: int) -> int:
    try:
        return micros(text)
    except ValueError:
        return fallback


def _values(headers: dict[str, Any], name: str) -> tuple[str, ...]:
    for key, value in headers.items():
        if key.lower() == name:
            items = value if isinstance(value, list) else [value]
            return tuple(item if isinstance(item, str) else json.dumps(item) for item in items)
    return ()


def translate(inp: dict[str, Any]) -> Observation:
    received = inp["received"]
    held_in = inp.get("holds_passport")
    held_issuer = (held_in or {}).get("issuer", ISSUER)
    answered_by = received.get("issuer", held_issuer)
    held = None if held_in is None else Held(held_issuer, held_in["subject"], held_in["revision"], DIGEST)
    if inp.get("asked"):
        asked = dict(inp["asked"])
    elif held is not None:
        asked = {"subject": held.subject}
    else:
        asked = {"authority": "https://login.example.net/tenant-42", "identifier": "4f1c9a2e-77b0"}

    body_value = received.get("body")
    evaluated = _instant(body_value.get("evaluated_at") if isinstance(body_value, dict) else None, micros(NOW))
    now = _instant(inp.get("now"), evaluated)
    reused = bool(received.get("reused"))
    cache_control = _values(received.get("headers") or {}, "cache-control")
    age = _values(received.get("headers") or {}, "age")
    if received.get("cache_expired"):
        lifetime = DEFAULT_MAX_AGE
        if not cache_control:
            cache_control = (f"max-age={lifetime}",)
        else:
            for directive in ",".join(cache_control).split(","):
                name, _, value = directive.strip().partition("=")
                if name.lower() == "max-age" and value.isdigit():
                    lifetime = int(value)
                    break
        reused, now = True, evaluated + (lifetime + 1) * 1_000_000

    if "error" in received:
        got: Response | Unanswered = Unanswered("timeout")
    else:
        if "body_text" in received:
            body = received["body_text"].encode("utf-8", "surrogatepass")
        elif "body" in received:
            body = json.dumps(received["body"]).encode("utf-8")
        else:
            body = b""
        at = min(evaluated, now) if reused else now
        got = Response(status=received["status"], body=body, cache_control=cache_control, age=age, requested_at_us=at,
                       received_at_us=at)

    applied = None
    previous = inp.get("previously_applied")
    if previous is not None:
        # The suite gives the retained answer as a value and only whether it is past its directive. The record carries
        # the bytes and the headers a reader derives that from, so the case is translated into headers that give the
        # same answer: received one second past a max-age of 60 (expired), or just now with an hour's lifetime.
        earlier = json.dumps(previous).encode("utf-8")
        if inp.get("previously_applied_expired"):
            cache, at = (f"max-age={DEFAULT_MAX_AGE}",), now - (DEFAULT_MAX_AGE + 1) * 1_000_000
        else:
            cache, at = ("max-age=3600",), now
        applied = Applied(issuer=answered_by, body=earlier, cache_control=cache, age=(), requested_at_us=at,
                          received_at_us=at)
    return Observation(asked=asked, held=held, answered_by=answered_by, received=got, applied=applied,
                       decided_at_us=now, reused=reused, irreversible=bool(received.get("irreversible")))


def received_of(value: dict[str, Any], now: int) -> Response | Unanswered:
    """A revocation answer as the suite gives it (``{"status", "body"}``, ``{"status"}`` or ``{"error"}``), received
    at ``now``."""
    if "error" in value:
        return Unanswered("timeout")
    if "body_text" in value:
        body = value["body_text"].encode("utf-8", "surrogatepass")
    elif "body" in value:
        body = json.dumps(value["body"]).encode("utf-8")
    else:
        body = b""
    headers = value.get("headers") or {}
    return Response(status=value["status"], body=body, cache_control=_values(headers, "cache-control"),
                    age=_values(headers, "age"), requested_at_us=now, received_at_us=now)


def anchors_of(msg: dict[str, Any]) -> ai_passport.Anchors:
    """A verifier case's configuration: ``trust_anchors`` where present, else the one ``issuer`` with ``jwks``.
    ``issuer_rank`` is one list for the vectors; it ranks every authority the issuers share."""
    inp = msg["input"]
    configured = inp.get("trust_anchors") or {msg["issuer"]: {"jwks": msg["jwks"]}}
    issuers: dict[str, ai_passport.IssuerAnchor] = {}
    for name, entry in configured.items():
        grants = None
        if "authorities" in entry:
            grants = tuple(ai_passport.Grant(item) if isinstance(item, str)
                           else ai_passport.Grant(item["id"], frozenset(item["tenants"]))
                           for item in entry["authorities"])  # fmt: skip
        issuers[name] = ai_passport.IssuerAnchor(name, ai_passport.keys_of_jwks(entry["jwks"]),
                                                 tuple(entry.get("responders", ())), grants)  # fmt: skip
    authorities = {grant.authority for anchor in issuers.values() for grant in anchor.grants or ()}
    if inp.get("presenter"):
        authorities.add(inp["presenter"]["authority"])
    rank = ai_passport.ranked(inp["issuer_rank"], sorted(authorities)) if inp.get("issuer_rank") else {}
    return ai_passport.Anchors(issuers, rank)


def verify_case(msg: dict[str, Any]) -> dict[str, Any]:
    inp = msg["input"]
    now = micros(inp["now"])
    raw = (inp["passport_text"].encode("utf-8", "surrogatepass") if "passport_text" in inp
           else json.dumps(inp["passport"]).encode("utf-8"))  # fmt: skip
    presenter = None
    if inp.get("presenter"):
        p = inp["presenter"]
        presenter = ai_passport.Presenter(p["authority"], p["identifier"], p.get("authenticated", True),
                                          p.get("resolved_by", "authentication"), p.get("tenant"))  # fmt: skip
    higher = {name: received_of(answer, now) for name, answer in (inp.get("higher_ranked_answers") or {}).items()}
    verdict = ai_passport.verify(raw, anchors=anchors_of(msg), now_us=now, revocation=received_of(inp["revocation"], now),
                                 presenter=presenter, higher_ranked=higher,
                                 refetched=bool(inp.get("refetched") or inp.get("fetched_by_presenter_identity")))  # fmt: skip
    return {"outcome": verdict.outcome, "step": verdict.step, "why": verdict.why}


def records_of(state: dict[str, Any]) -> dict[str, ai_passport_responder.Subject]:
    """A responder case's ``state`` as the issuer's records."""
    records: dict[str, ai_passport_responder.Subject] = {}
    for name, entry in state["subjects"].items():
        issued = tuple(ai_passport_responder.Issued(p["revision"], micros(p["valid_to"]) if "valid_to" in p else None,
                                                    bool(p.get("superseded")))
                       for p in entry.get("passports", ()))  # fmt: skip
        rows = tuple(ai_passport_responder.Revocation(r["reason"], micros(r["created_at"]),
                                                      micros(r["lifted_at"]) if r.get("lifted_at") else None)
                     for r in entry.get("revocations", ()))  # fmt: skip
        bindings = tuple(ai_passport_responder.Binding(b["authority"].get("id"), b["identifier"], bool(b.get("withdrawn")))
                         for b in entry.get("bindings", ()))  # fmt: skip
        parent = entry.get("parent")
        if parent is not None and not isinstance(parent, str):
            parent = ai_passport_responder.UNRESOLVABLE
        records[name] = ai_passport_responder.Subject(issued, entry["state_version"], rows,
                                                      entry.get("min_required_revision", 1), bindings, parent)  # fmt: skip
    return records


def respond_case(msg: dict[str, Any]) -> dict[str, Any]:
    state = msg["state"]
    # The suite gives the query as a mapping of decoded values, except that a malformed percent sign (R19) is kept as
    # sent. A client percent-encodes every value it sends, so each is encoded here with ``%`` left as it is, and the
    # responder reads the query component itself.
    query = "&".join(f"{name}={quote(value, safe='%')}" for name, value in (msg["request"].get("query") or {}).items())
    reply = ai_passport_responder.answer(records_of(state), query, state["now"],
                                         by_identity=state.get("answers_by_identity", True))  # fmt: skip
    return {"status": reply.status, "headers": dict(reply.headers), "body": reply.json()}


def handle(msg: dict[str, Any]) -> dict[str, Any]:
    role = msg.get("role")
    if role == "verifier":
        return verify_case(msg)
    if role == "responder":
        return respond_case(msg)
    if role != "caller" or msg.get("mode") == "http":
        return {"error": "this adapter answers the caller role from recorded inputs only"}
    return {"outcome": decide(translate(msg["input"])).outcome}


def main() -> None:
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            out = handle(json.loads(line))
        except Exception as exc:  # noqa: BLE001 - the suite reads an error line per case and serves the next
            out = {"error": f"{type(exc).__name__}: {exc}"}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
