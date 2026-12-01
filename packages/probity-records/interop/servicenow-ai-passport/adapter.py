"""The AI Passport conformance suite's caller role, answered by ``probity_records.passport_check.decide``.

The suite (github.com/ServiceNow/ai-passport, conformance/, Apache-2.0) starts this command once and writes one JSON
request per line; each answer is one JSON line. Only the caller role is answered here::

    python3 run.py --role caller --adapter "python3 <this file>"

``translate`` turns a caller case's ``input`` into the ``Observation`` a passport-check/v1 receipt records, so every
case the suite runs is a receipt the rule would have to accept or refuse:

- ``received`` becomes the response as received: the status, the body bytes (``body`` serialized, ``body_text`` as
  given, nothing for a bare status), every ``Cache-Control`` and ``Age`` value. ``{"error": ...}`` is no response.
- the clock is ``input.now``, or the answer's own ``evaluated_at`` where the case sets no clock (the suite then tests
  something other than time). A reused answer was received when it was evaluated; a fresh one when the caller decided.
- ``cache_expired`` is an answer whose lifetime has passed: it is applied one second after its ``max-age`` (60 where
  the case names none) ends, as a reuse.
- the held Passport's issuer, and the issuer whose responder answered, are the case's ``issuer`` members where it has
  them, and the suite's issuer otherwise.
- ``input.asked`` is what was asked; a case that names neither it nor a held Passport asked by identity.

Every value the suite sends is a test input written by its authors, so this file reads it plainly.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from probity_records.grants import micros
from probity_records.passport_check import (
    Applied,
    Held,
    Observation,
    Response,
    Unanswered,
    decide,
    valid_answer,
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
        got = Response(received["status"], body, cache_control, age, min(evaluated, now) if reused else now)

    applied = None
    previous = inp.get("previously_applied")
    if previous is not None:
        if not valid_answer(previous):
            raise ValueError("previously_applied is not a valid answer")
        # The suite gives only whether the retained answer is past its directive. The record carries the headers a
        # reader derives that from, so the case is translated into headers that give the same answer: received one
        # second past a max-age of 60 (expired), or just now with an hour's lifetime.
        if inp.get("previously_applied_expired"):
            applied = Applied(previous, now - (DEFAULT_MAX_AGE + 1) * 1_000_000, (f"max-age={DEFAULT_MAX_AGE}",), ())
        else:
            applied = Applied(previous, now, ("max-age=3600",), ())
    return Observation(asked=asked, held=held, answered_by=answered_by, received=got, applied=applied,
                       decided_at_us=now, reused=reused, irreversible=bool(received.get("irreversible")))


def handle(msg: dict[str, Any]) -> dict[str, Any]:
    if msg.get("role") != "caller" or msg.get("mode") == "http":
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
