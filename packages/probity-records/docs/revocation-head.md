# The revocation head

A revocation list says what is revoked. It does not say that it is still the newest list: a reader that holds list N
cannot tell from list N alone whether list N+1 exists and is being withheld from it, or whether a cache in front of the
source keeps serving N. A revocation head is the statement that answers that. A root of the chain signs, on every new
list and on a timer, that list `seq` of chain `listId`, with digest `head`, is the newest until `nextUpdate`.

## Format

    {"body": {"type": "https://probityai.github.io/agent-evidence-vectors/predicate/v2/revocation-head",
              "listId": id, "seq": n, "head": "sha256:<64 lowercase hex>",
              "issuedAt": "YYYY-MM-DDTHH:MM:SSZ", "nextUpdate": "YYYY-MM-DDTHH:MM:SSZ", "issuerKey": b64},
     "sig": b64 Ed25519 over b"probity-revocation-head-v1\x00" || JCS(body)}

The body has exactly these seven members. `listId` has a list's listId form (1 to 512 printable ASCII characters, no
space); `seq` is an exact integer from 1 to 2**53 - 1; `head` is the list digest form; both times are whole-second UTC
times that name real calendar instants, with `issuedAt < nextUpdate` and `nextUpdate - issuedAt` at most
`MAX_HEAD_WINDOW_S` (300 seconds); `issuerKey` is the canonical base64 of a raw Ed25519 key. The domain differs from the
list's (`probity-revocation-v1\x00`), so a list is never read as a head nor a head as a list. Received bytes are read
only through the package's strict JSON reader (`admitted_loads`, the TypeScript `parseReceived`), at most
`MAX_HEAD_BYTES` (4096) bytes: a duplicate member, invalid UTF-8, a number that is not I-JSON or trailing bytes is
`revocation_head_shape:not_i_json`. An integer member (`seq`, in a head and in a list) whose received bytes spell a float
(`2.0`, `2e0`, `20e-1`) is `revocation_head_shape` (a list: `revocation_list_shape`) in both readers, although JCS prints
it `2` and the root's signature holds: the signature covers the meaning, the reader refuses the spelling.

`sig` is a string: a `sig` that is not text, or a head with no `sig` member, is `revocation_head_shape` (step 1). A `sig`
that is text but not the canonical padded base64 of 64 bytes, or that does not verify, is
`revocation_head_signature_unverified` (step 3), and only after step 2: a key that is no root is
`revocation_head_signer_not_a_root` whatever its `sig` says.

## Judging a head

A reader pins the chain it follows (`RevocationState(roots=..., list_id=...)`) and judges a head against the state it
holds. `currency_at(head, now_ns)` gives exactly one outcome; the first failing check of this order decides:

| step | check | outcome, code |
|---|---|---|
| 1 | the head is exactly the format | unverified, `revocation_head_shape` |
| 2 | `issuerKey` is a root of this state | unverified, `revocation_head_signer_not_a_root` |
| 3 | the signature verifies | unverified, `revocation_head_signature_unverified` |
| 4 | `issuedAt` is at most the skew after now | unverified, `revocation_head_from_future` |
| 5 | `listId` is the pinned chain | other_chain, `revocation_head_other_chain` |
| 6 | the same `seq` names the same digest | fork, `revocation_head_fork` |
| 7 | `seq` is not later than the state's | behind, `revocation_head_behind` |
| 8 | `seq` is not earlier than the state's | stale, `revocation_head_stale` |
| 9 | now plus the skew is before the earlier of `nextUpdate` and `issuedAt` plus the window | expired, `revocation_head_expired` |
| 10 | otherwise | current |

Only `current` admits work. Times are compared in integer nanoseconds, with `MAX_SKEW_S` (5 seconds): at the end of
the window the head is expired, and one nanosecond earlier it is current. A reader may judge with a shorter window
(`window_s`, 1 to 300), never a longer one, so the publisher's signed value decides when every reader stops. The seq
checks come before expiry on purpose: a fork is a root's signed equivocation and is reported as a fork whatever its
age, and a lagging mirror's head is stale whatever its age. A state at seq 0 is behind every verified head of its
chain. The signer must be a root of the state judged, so after a rotation the successor's heads verify and the revoked
root's do not, and a state that has not applied the rotation answers unverified to the successor, never behind. Every
fault inside the check ends unverified; none is ever current and none escapes.

`currency(head, clock)` judges at the reader's own time and takes only a `HighWater` clock, which it reads once, so a
host clock stepped back never reopens an expired head. A clock that cannot be read raises, and no outcome is given.
The state keeps no head: holding the latest `nextUpdate` seen is the reader's job.

## Publishing

`sign_revocation_head(signer, *, list_id, seq, head, issued_at, next_update)` holds the body to the format before it
signs, so a publisher cannot sign a head its readers refuse. A publisher signs a new head at least every
`HEAD_RESIGN_S` (75 seconds, a quarter of the window), so a reader that misses three heads stays current. The head is
signed by the list root itself; no delegated head key exists. `head_digest(signed)` is the digest a record names as
the head it was judged under.

## Vectors

`vectors/shared/revocation_head.json` holds one row per outcome and per code with the window, skew and expiry
boundaries, and `vectors/shared/revocation_query.json` holds the lookups every reader answers alike (a kind outside the
format is refused `unknown_revocation_kind`, never answered not revoked). The Python reader and the TypeScript twin
give the same outcome and code on every row.
