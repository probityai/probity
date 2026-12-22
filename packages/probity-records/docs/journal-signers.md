# Who signed each journal line

`verify_journal` reports `signers`, one entry per line in order: `{"line": n, "signer": {"keyId", "rootKeyId",
"delegation"}}`. `keyId` is the key whose signature verified the line, found by trying every accepted key, never read
from the envelope's unsigned `keyid`. `rootKeyId` is the pinned key the signature rests on: the key itself, or the root
that certified a session key, whose certificate (scope and half-open window) is `delegation`. A line that no accepted
key verifies has `"signer": null`. `check_signed_record` reports the same `signer` for one record. Once a key verified
the signature, both readers name it whatever follows: a payload that is not admitted JSON, a check that raised, or a
refused certificate beside the record (reported, and adding no key) never hides it. A caller that receives a record
claiming an actor compares that claim with the signer; a named signer is not acceptance, so read the line's failures
too (a revoked key or a session key used outside its window is still named).

## What verify_journal re-runs

`verify_journal(path, keys, checkpoint, trust=Trust(...))` re-runs the grant, quorum, revocation and
governance checks from the records and the trust the auditor pins, and re-counts every human approval
(M of N) under the approver keys and threshold the auditor pinned, re-verifying each approver's own
signature. An export seal is re-checked with `verify_export_seal` or `python -m probity_records
verify-export`.
