# Verified identities of a request

`probity_records.verified_identities` answers one question for a service that receives requests from agents: who is this? It takes the credentials a request presented, the trust bundle the service pins and the time, and it returns the canonical identities of the request ([canonical-identity.md](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/canonical-identity.md)) with the transport identity beside them. It returns no allow or deny. An access list, a policy engine or a log reads the same answer.

```python
from probity_records.verified_identities import RequestFacts, verified_identities

identities = verified_identities(
    {"user": user_token, "agent": agent_token},
    bundle,                      # the pinned trust bundle, a parsed JSON document
    "2026-11-23T12:00:00+00:00",
    transport,                   # the mutual-TLS peer the TLS layer verified, or None
    request=RequestFacts(method="POST", url="https://billing.example.com/mcp/refund", content=body,
                         dpop=dpop_header),
)
```

`verify_request` takes the same arguments and also returns what a service that keeps state spends once: the possession proof, and the stamp's `nonce` until its `expires`. A DPoP proof (`possession.DpopProof`) is spent under `possession.proof_key(jkt, jti)` until its `replay_exp`, which is `iat` plus the freshness skew plus `possession.REPLAY_GRACE`, the last second at which the same proof could still pass; with a server nonce checker (`nonce=`, below) it is the earlier of that and the end of the nonce's life, plus the grace; a certificate proof (`possession.CertificateProof`) names the confirmed thumbprint and has nothing to spend. The TypeScript `verifyRequest` returns the same values (`proof.jkt`, `proof.jti`, `proof.iat`, `proof.replayExp`, and `proofKey`), so a receiver in either language spends the same key for the same window.

## The trust bundle

```json
{
  "version": 2,
  "environment": "prod",
  "tenant": "acme",
  "audience": "https://billing.example.com/mcp",
  "profile": "strict",
  "issuers": {
    "https://idp.example.com/realms/agents": {
      "keys": [{"kty": "OKP", "crv": "Ed25519", "x": "...", "kid": "idp-1"}],
      "pins": [{"thumbprint": "<RFC 7638 thumbprint>", "roles": ["user", "agent"], "tenants": ["acme"]}]
    },
    "gateway.example.com/t/acme": {
      "keys": [{"kty": "OKP", "crv": "Ed25519", "x": "..."}],
      "pins": [{"thumbprint": "<RFC 7638 thumbprint>", "roles": ["stamp"], "tenants": ["acme"]}]
    }
  },
  "anchors": []
}
```

Every member is required and no other member is allowed; `version` is 2, and a version 1 document is refused. `anchors` lists the keys that sign evidence ([trust-bundle.md](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/trust-bundle.md)); `issuers` may be empty only when `anchors` is not. Each pin names one listed key by its RFC 7638 thumbprint and says which roles (`user`, `agent`, `sponsor`, `stamp`) it may sign for and in which tenants. A key signs a credential only for a role and a tenant its pin names, so a key pinned for user tokens never makes an agent. A token issuer is an `https` URL and its keys carry `kid`. A stamp key is an Ed25519 key pinned for `stamp` alone. A private member, an RSA key shorter than 2048 bits, a key listed twice or a pin that names no listed key is refused as `trust_bundle_malformed`.

## Credentials

A request presents one of two things:

- **Identity-provider tokens**, when an agent calls the service directly: `user` (an RFC 9068 access token, `typ` `at+jwt`, or an identity assertion grant, `oauth-id-jag+jwt`), `agent` (the agent client's own access token) and `sponsor` (an ID token, for an agent acting for no user).
- **The agent stamp**, when the call comes through a gateway that verified the principals and forwards the stamp instead of their tokens. The stamp is an HTTP message signature (RFC 9421) over the request, so it is read from the request's header lines (`RequestFacts.headers`, one `(name, value)` pair per line received), not from a token role. A stamp is never presented beside tokens (`identity_sources_mixed`).

## Checks, in order

For each token:

1. A compact JWS of base64url JSON objects with no repeated member (`token_malformed`).
2. No header member that names a key: `jku`, `jwk`, `x5u`, `x5c` (`token_header_names_a_key`). No `crit`: this verifier implements no extension (`token_critical_unsupported`).
3. `iss` is a pinned issuer (`principal_issuer_untrusted`); `kid` selects exactly one of its keys (`token_kid_unknown`); that key is pinned for this role in the bundle's tenant (`principal_key_not_pinned`).
4. `typ` is the role's type (`token_type_mismatch`).
5. The signature verifies under the pinned key with the algorithm the key's type takes: EdDSA, ES256 or RS256 (`token_signature_unverified`). `alg` `none` never verifies.
6. `sub` and the client (`client_id`, or `azp` for an ID token) are non-empty strings; `iat` and `exp` are integers with `exp` after `iat` (`token_malformed`).
7. `aud` names the bundle's audience (`token_wrong_audience`).
8. `iat` is not after the time (`principal_not_yet_valid`), `nbf` is not after it (`token_not_yet_valid`), and the time is before `exp` (`principal_expired`).

Then for the request:

- A user's token with no agent token is kind `unknown`: the absence of an agent never means a human acted. A user's token that names an agent in `act` while no agent token is presented is refused (`principal_credential_missing`).
- The user's `act` claim names the presented agent first (`principal_act_names_another_agent`); the user's token was issued to the agent's client (`principal_user_token_not_issued_to_agent`). A sponsor answers for an agent (`principals_need_agent`).
- Every token bound to a key (RFC 7800 `cnf`) is bound to the same key (`possession_not_the_grant_key`) and is proven held for this request by `possession.check_possession`: a DPoP proof for this method, this URL and these body bytes, whose `ath` binds the agent's token, an RFC 9421 `pop` signature over the same request (below), or the confirmed client certificate. A token and proof captured on one route and replayed on another fails `dpop_htu_mismatch`. The proof is returned so a service that keeps state spends it once. The proof can also be an RFC 9421 message signature labelled `pop` (`possession.check_message_signature`), covering `@method`, `@target-uri`, `@authority`, `content-digest` and `authorization`, checked with the holder key the verifier holds (`holder_jwk`) once its thumbprint is the token's `cnf.jkt`; a request that carries both a DPoP proof and a `pop` signature is `possession_proof_ambiguous`.
- Every proof names its binding profile, and the possession record carries it (`possession.BINDING_PROFILES`): `dpop-content-digest` and `httpsig-content-digest` bind the body bytes the holder signed, `mtls` binds the TLS channel and nothing past the TLS terminator, plain `dpop` binds no arguments. A DPoP or `pop` record also names its `freshness`, `server-nonce` or `clock`. The verifier admits `possession.ARGUMENTS_BOUND` unless the caller passes `admit`: plain DPoP outside it is `dpop_content_unbound`, any other profile outside it `possession_binding_not_admitted`. `possession.possession_label` prints a record's profile word for word; a record written before records named their profile reads "holder-bound, binding not recorded" and never counts as arguments bound. A record proves which profile the presenter used, never by itself that the arguments were bound: that is proved where the body exists, by the proof-level vectors and at admission. The record-level vectors are GV31 to GV54 of `vectors/shared/grants.json`, where each record is read inside the journal that carries it, not rows of `identity.json` as first planned (that file holds principal blocks with no journal): each profile and freshness pair held, every mismatched binding and method pair, the old-shape records, a pop signature record with no binding, its call-site window, and its replay across two permits. Each row's `possessionLabels` is the printed label of every authorize line's record, by line number, null for a record no reader admits; a second reader derives each word for word from the record alone.
- A DPoP or `pop` record also carries `checked`, the whole second of the verifier's clock its online check compared the proof with, and an offline reader judges the proof only against it. `possession.admit_window` (TypeScript `admitWindow`) gives the exact online bounds: `created - 5` to `created + 14` for a `pop` signature, whatever skew the auditor pins, and `iat - skew` to `iat + skew` for DPoP. On a grant allow, the call-site check admits a record iff its `checked` lies inside that window (`possession_iat_outside_skew` otherwise). The journal's `at` orders the chain and dates nothing about a proof: a write held by the lock, a second writer whose clock runs ahead or a wall-clock step back moves `at` but, for such a record, no verdict. The replay memory (`duplicate_proofs`) reads no clock: every authorize record that carries a DPoP or `pop` record, on any reason or decision path, spends that proof over its own window plus `REPLAY_GRACE`, read from the signed `iat`, and a record is a replay when the earliest earlier spend of the same proof (key, method and `iat`) names another permit, or, for a proof never spent before, when the earliest earlier spend of the same key whose window meets its own does; a spend whose `permitId` is neither text nor null is `<method>_proof_permit_invalid`. In a journal such a record never reaches the memory: `verify_journal` (TypeScript `verifyJournal`) and `check_signed_record` refuse a tool-call record whose `permitId` or `reason` is neither text nor null as they read it, with `record_member_invalid:permitId` or `record_member_invalid:reason`, and `duplicate_proofs` keeps its own refusal for records handed to it directly. The auditor's skew is a whole number of seconds from 0 to 2**53 - 1 in both readers (`possession.skew_problem`); any other value is refused before a window is built. A captured proof replayed carries the same `iat`, so the memory finds every second spend by itself; the window audits each record. Two bounds are named: a short-lived signature checked after its own `expires` is not refused offline (the record carries no `expires`), and a nonce or `jti` reused with a new `iat` whose window meets the first is reported as a replay. A record in the earlier DPoP form `{iat, jkt, jti, method}` carries no `checked`, so its own `at` is the only time left, and it bounds the check from above only: the journal stamps a line at the later of now and the latest `at` in the file, so a held write or a second writer whose clock runs ahead puts `at` at or after the check. That form is refused iff `iat - at > skew`, a proof no check at or before the write admits; an `at` far past `iat` refuses nothing, since an honest held write looks the same. Two limits of that form are named. A wall clock stepped back between the check and the write past every `at` in the file, or a journal clock that lags the check's, puts `at` before the check, so an honest proof whose `iat` the check admitted ahead of it is still refused once `iat - at > skew`: a false refusal, never a false admission. And the auditor's pinned skew is not enforced on the stale side of that form: a gateway that ran a wider skew than the auditor pins, or skipped its stale check, is not detected offline from such a record (it is from a record that names its profile, through `checked`). The record rows are GV31 to GV54 of `grants.json` (GV43 removed); GV45 and GV49 pin an honest record held 60 s and 600 s past its check, GV53 an honest earlier-form DPoP record held an hour, GV54 an earlier-form DPoP proof made an hour before its record's `at` beside a second proof (held, not a replay), and GV35 an earlier-form DPoP proof made 121 s after its record's `at`.
- With `verify_request(..., nonce=ReplicaNonce(keys, server, replica, life_s))` the verifier provides a server nonce (RFC 9449 section 8) and a DPoP proof must carry, in its `nonce` claim, one this replica of this server issued within `life_s` seconds (at most 15): `possession_nonce_missing`, `possession_nonce_malformed` (not the one spelling: `<server>.<replica>.<issued>.<tag>`, the issued second with no leading zero, the tag the canonical base64url of 16 bytes), `possession_nonce_forged` (the HMAC-SHA-256 tag verifies under neither key), `possession_nonce_other_server` (RFC 9449 section 9: a nonce is accepted only by the server that issued it), `possession_nonce_other_replica`, `possession_nonce_future`, `possession_nonce_stale`, in that order. A replica whose single-use store does not survive a restart takes a new replica name at each start, so a nonce from before a crash is `possession_nonce_other_replica` after it. Without a checker a proof's `nonce` claim is not read: the server provided none.

For a stamp (`stamp.verify_stamp`), in this order:

1. The four fields `Probity-Principals`, `Content-Digest`, `Signature-Input` and `Signature` are each given once, in any case (`stamp_repeated`), and all four are present once any is (`stamp_malformed`). A `Signature` with no `probity` member belongs to another signer and is not a stamp.
2. Each is an RFC 8941 dictionary, read by `agent_evidence_verify.structured_fields` (`stamp_malformed`).
3. The `probity` signature input covers exactly `("@method" "@target-uri" "@authority" "content-digest" "probity-principals")`, in that order, and has exactly the parameters `created`, `expires` (Integers), `nonce`, `keyid` (Strings, the nonce at most 128 bytes), `alg="ed25519"` and `tag="probity-principals/v1"` (`stamp_header_invalid`).
4. `keyid`, the lowercase hex SHA-256 of a raw Ed25519 key, names exactly one key the bundle lists (`stamp_key_mismatch`), and that key is pinned for `stamp` in the bundle's tenant (`principal_key_not_pinned`). The key id only picks among listed keys: a stamp never brings its own key.
5. `Content-Digest` is exactly one `sha-256` Byte Sequence (`stamp_malformed`) and it is the digest of the body received (`stamp_request_mismatch`).
6. The Ed25519 signature verifies over the RFC 9421 signature base built from the request the service received: its method, its own external URL and that URL's authority (`stamp_forged`). A stamp signed for another method, route, host or port therefore fails here.
7. `expires` is after `created` (`stamp_malformed`) and at most 300 seconds later (`stamp_lifetime_too_long`); `created` is not after the time (`stamp_not_yet_valid`); the time is before `expires` (`stamp_expired`).
8. `Probity-Principals` is exactly the String members `id`, `client` and `principals`, in that order, with `principals` a `sha256:` identity digest (`stamp_malformed`); `id` is a canonical identity string (`stamp_identity_mismatch`) of kind `agent` (`stamp_downgraded`) naming the user it acts for (`stamp_no_user`) and an agent that is not that user (`stamp_downgraded`).

The verifier remembers nothing. A service that keeps state spends `(nonce, expires)` in its own single-use store after these checks pass, so a captured stamp cannot be replayed even on the same request.

A gateway signs with `stamp.sign_stamp`:

```
Probity-Principals: id="aid1!agent;user=...;chain=...;act=sha256:...", client="agent-refunds", principals="sha256:..."
Content-Digest: sha-256=:<base64 SHA-256 of the body>:
Signature-Input: probity=("@method" "@target-uri" "@authority" "content-digest" "probity-principals");created=1795435190;expires=1795435250;nonce="...";keyid="<hex SHA-256 of the raw key>";alg="ed25519";tag="probity-principals/v1"
Signature: probity=:<Ed25519 signature>:
```

The user, the agent chain, the `act` digest and the `grants` digest are read from `id`, so the stamp carries each once and they cannot disagree.

A gateway may sign stamps with a short-lived window key rather than a key pinned directly ([key-delegation.md](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/key-delegation.md)). It then sends the key's certificate in one more field, `Probity-Stamp-Window` (base64 of the certificate's canonical JSON), and the service reads the stamp with `stamp.verify_stamp_in_window`, which pins the roots instead of the key. Besides the checks above, it requires that the field is present once (`stamp_window_missing`, `stamp_window_malformed`), that the certificate verifies under a pinned root (`stamp_window_refused`), and that both the stamp's `created` and the service's own time fall in the certificate's half-open window [notBefore, notAfter) (`stamp_window_outside`); the stamp must then verify under the certificate's session key. The signer chooses `created`, so it proves nothing about when the stamp was made; the service's own time is the one time it knows the stamp already existed at. A stamp is therefore never accepted at or after its window's notAfter, even when its `expires` is later. A stamp still in flight at notAfter is refused too, so a gateway should move to its next window's key a little before the current window ends. That key's stamps are accepted only once its own notBefore has passed, for both `created` and the service's clock, so the successor certificate must be issued with a notBefore that precedes the current window's notAfter by at least the transit time plus the largest clock difference between gateway and service. Overlapping windows are valid; a successor that starts exactly at its predecessor's notAfter leaves the gateway no key it can switch to early.

Last, every ref of the request identity and of the transport identity is in the bundle's environment (`identity_environment_mismatch`), so a staging identity is never read in production, and the bundle's profile is applied: `strict` refuses kind `unknown` (`identity_actor_unknown`).

## The identity

For tokens: kind `agent`; the user ref is the user token's `iss` and `sub`; the chain is the agents of the user token's `act` claim, root first, ending with the presented agent; `act` is `digests.act_chain_digest` of the claim; the sponsor ref comes from the sponsor token. Every ref is scoped by the bundle's environment and named by its issuer.

## The agent browser's signature

An agent that browses the web through a signing browser proxy sends no stamp and no tokens to the sites it visits: a site has no trust bundle for the agent's principals, and the stamp's `Probity-Principals` names the user, which a browsing agent must not disclose to every site. The proxy signs each request with one Web Bot Auth signature under the agent's own key instead, and binds it to the session's verified principals with one field:

```
Probity-Stamp-Digest: "sha256:<64 lowercase hex digits>"
```

- It is an RFC 8941 String, never a Token or a Byte Sequence, holding `digests.stamp_digest` of the principals digest, the act chain digest and the grant chain digest of the request ([identity-digests.md](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/identity-digests.md)). It is the same digest a stamp would bind, so the request and the record of the session that released it name one set of principals, and the site learns no user from it.
- It is always covered by the signature: label `agent`, tag `web-bot-auth`, covered `("@method" "@target-uri" "@authority" "content-digest" "probity-stamp-digest" "signature-agent";key="agent")`, `created`, `expires` at most 60 seconds later, `nonce`, `keyid` the key's RFC 7638 thumbprint and `alg="ed25519"`. The label is never `probity`, so a service behind a gateway never reads this signature as a stamp.
- A site checks it with `web_bot_auth/v1` ([web-bot-auth.md](https://github.com/probityai/probity/blob/main/packages/agent-evidence-verify/docs/web-bot-auth.md#the-agent-browser-profile)). A party that holds the session's record pins the field's value with `pinned_fields`, so a request validly signed for another session is refused as `pinned_field_mismatch`.

A proxy that cannot sign a request as it would leave, cannot release the user's login into it or cannot scrub its answer refuses it, sends nothing upstream and reports a registered code (check `browser.signer`, `browser.session` or `browser.proxy`): `browser_target_unsignable`, `browser_stamp_missing`, `browser_host_mismatch`, `browser_session_expired`, `browser_session_revoked`, `browser_session_value_in_request`, `browser_session_cookie_foreign`, `browser_session_no_grant`, `browser_release_unrecorded`, `browser_answer_unscrubbable`, `browser_body_too_large`, `browser_upgrade_refused`, `browser_tunnel_refused` and `browser_upstream_failed`.

## Vectors

`vectors/shared/verified_identities.json` holds 124 cases, written by `scripts/gen_shared_vectors.py` from `verified_identities_vectors.py` with fixed keys and deterministic signatures. The TypeScript verifier (`node/probity-records-verify/src/verified.ts`) reports the same identities, the same proof and stamp spend values, or the same refusal code for each. An accepted case's `proof` is `possession.possession_record` of the proof and, for DPoP, its single-use `key` and the `expires` a store must remember it until: `{"method": "dpop", "iat", "jkt", "jti", "key", "expires"}` or `{"method": "mtls", "x5t#S256"}`. VI16 holds the window at the oldest accepted `iat`, and VI17 holds the key to the UTF-8 bytes of a `jti` that is not ASCII. A case that configures the verifier carries `verifier`: `nonce` is the server nonce checker (`keysB64`, `server`, `replica`, `lifeS`), and VN1 to VN15 hold each nonce code, the second spelling, the nonce of another server, of another replica and of a restarted one, and key rotation. The agent browser's signature has its own twelve cases in `packages/agent-evidence-verify/vectors-web-bot-auth`, decided the same way by the Python reader and the TypeScript one (`node/probity-records-verify/src/webbotauth.ts`).
