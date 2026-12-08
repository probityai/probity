# Agent credentials

`agent_credential/v1` checks one agent credential that an agent presented to you: an SD-JWT VC
([draft-ietf-oauth-sd-jwt-vc](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/) over
[RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)) signed by an issuer for the agent's key, with a Key Binding JWT
that answers your own request, and the issuer's
[Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/). It runs offline, from what you
hold.

## What you pin

| Assessment member | Meaning |
| --- | --- |
| `presentation` | The case artifact holding the compact `<issuer JWT>~<disclosures>~<KB-JWT>` text. |
| `vct` | The credential type you accept: the credential's `vct`, or a type it lists in `aka_vcts`. |
| `issuer_key_set` | `{"iss": <issuer>, "keys": [<public JWK>...]}`: Ed25519 (`OKP`) or P-256 (`EC`) keys. |
| `verifier_request` | `{"nonce", "aud", "at", "used_nonces"}`: your request, the instant T you made it (whole seconds), and the nonces you already accepted. |
| `status_list` | The case artifact holding the issuer's status list JWT for the credential's `status.status_list.uri`. |

A missing input is `not_established`, decided before any check in one order; the first missing input names the
reason: the presentation file (`presentation_unavailable`), the issuer key set or an empty one
(`issuer_key_set_unavailable`), the verifier request or its `nonce` or `aud` (`verifier_request_unavailable`), its
instant `at` (`evidence_time_unavailable`), its `used_nonces` (`used_nonces_unavailable`: without the nonces you
already accepted the reader cannot tell a replay), and the status list member or its file (`status_list_unavailable`).
The reader never fills a gap with a default. A member present in the wrong shape (a JSON null included, an empty
string, an `at` that is not whole seconds, a `used_nonces` that is not a list of non-empty strings) or a request member
other than these four is an input error with no decision.

## What it checks, in order

1. The presentation is one compact SD-JWT+KB in US-ASCII with no whitespace, every part in canonical unpadded
   base64url. A padded or standard-alphabet disclosure is refused, never re-encoded: the digest is taken over the
   exact text.
2. The issuer JWT is `typ` exactly `dc+sd-jwt` (`vc+sd-jwt`, an `application/` prefix and every case variant are
   refused) and verifies under a pinned key, with `EdDSA` only for an Ed25519 key and
   `ES256` only for a P-256 key. A key the JWS header names (`jwk`, `x5c` and the rest) is never used; `crit` is
   refused.
3. The disclosures process as RFC 9901 section 7.1 says: each digest appears once, each disclosure is presented once
   and used once, a disclosure never names a claim already present. `_sd_alg` is `sha-256`. `iss`, `nbf`, `exp`,
   `iat`, `cnf`, `vct`, `vct#integrity`, `aka_vcts`, `status` and `_sd_alg` are plain claims: a disclosure naming
   one, or an `_sd` member or `...` element anywhere under one, is refused, so a holder can never withhold them.
4. `iss` is the pinned issuer, and the type you accept equals `vct` or one member of `aka_vcts`, byte for byte: no
   case folding, Unicode normalisation or trimming. `aka_vcts`, when present, is a non-empty array of unique non-empty
   strings that does not contain `vct`; `vct#integrity` must be a string and is not read. The decision's scope names
   the type you accept (`vct`) and the type the credential presents (`presented_vct`), so a match through `aka_vcts`
   is visible; `presented_vct` is recorded only after the issuer signature and the disclosures check, and only when it
   is a string.
5. `iat` and `exp` are whole seconds, and `nbf` too when present (a fraction, a string, a boolean or a JSON null is
   refused), the lifetime `exp - iat` is at most 24 hours, and T lies in `[max(iat, nbf), exp)`.
6. `cnf` is present and holds one public JWK; the KB-JWT (`typ` `kb+jwt`) is signed by it, its `sd_hash` covers the
   presented bytes up to the last tilde, its `nonce` and `aud` equal your request's, the nonce is not one you already
   accepted, and its `iat` lies in `[T - 300, T]`.
7. `status` is present and names `status_list.idx` (a non-negative integer) and `uri`. The list JWT is `typ`
   exactly `statuslist+jwt`, signed by a pinned issuer key (the same key set as the credential: no second trust
   root), with `sub` equal to that `uri` and, when it names an `iss`, the pinned issuer. Bytes that are not that list
   (another key, another `typ`, `sub` or `iss`) cannot tell, whatever they hold. It speaks for `iat <= T < iat + ttl`,
   `T < exp` when `exp` is present and `nbf <= T` when `nbf` is present; with neither `ttl` nor `exp` it speaks for no
   time. Every time member is whole seconds (a JSON null is malformed), `ttl` is not 0, `bits` is 1, 2, 4 or 8 and
   `lst` a ZLIB stream read in bounded steps up to 16 MiB; a list the pinned issuer signed for this `uri` that breaks
   one of these is refused.

## Decisions

| Outcome | When |
| --- | --- |
| `supported`, `credential_in_force` | Every check holds and the status slot holds 0 (VALID). |
| `contradicted` | A check failed; the reason names it (for example `disclosure_names_plain_claim`, `lifetime_over_24_hours`, `kb_nonce_mismatch`, `status_invalid` for 1, `status_suspended` for 2, `status_list_malformed`, `status_list_too_large`, `status_index_out_of_range`). |
| `not_established` | An input is missing (the reasons above), or the status list cannot tell: stale or not yet in force (`status_list_stale`), without a window, signed by another key, of another `typ`, for another `uri`, naming another issuer (`status_list_issuer`), unreadable, or holding a value other than 0, 1 and 2 (`status_unknown_value`). |

Only status 0 inside the list's window reads valid.

## Identity, never authority

The decision's scope reports `evidence_tier` from the ordered set `scored < declared < verified < credentialed`:
`credentialed` only when the final decision, after the kernel's caps, is `supported`, otherwise `declared` (what the
agent presented stands on its own word). A verdict the kernel holds as `not_established` (under
`--require-witness-scope EXTERNAL`, or in a hosted service under its operator's policy) reports `declared`, and its
cap check keeps the adapter's tier as `adapter_evidence_tier`. No claim the holder discloses or writes into the KB-JWT, and no tier claim the issuer signs, moves it. The scope
also states `authority`: the credential establishes who the agent is and satisfies no payment mandate. A spend is judged
by a payment reader against a mandate its principal signed.

## Shared modules

`agent_evidence_verify.sd_jwt` is the package's one SD-JWT parser (`parse`, `process`, `sd_hash`, `verify_jws`,
`holder_key`, `verify_key_binding`, `PLAIN_VC_CLAIMS`), and `agent_evidence_verify.status_list` its one Token Status
List reader (`reference`, `judge`, `decompress`, `slot_value`). Each refusal is an `SdJwtError` whose `code` names the
rule.

## Limits

The reader does not fetch keys, type metadata or status lists; it does not check `vct#integrity` against type
metadata; it reads the JWT form of a status list only. Try it with the [recipe example](../examples/agent-credential/),
built by `tests/data/agent-credential/generate.py` from fixed seeds.
