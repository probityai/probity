# Record envelope v2: erasable records

`probity_records.erasure` defines a record whose signed bytes stay verifiable after a data subject's key is destroyed.
A v1 record signs its fields in clear, so erasing anything in it breaks the hash chain and every transparency-log
inclusion proof over it. A verifier labels a journal with any v1 record `not erasable`.

## Retention classes

A schema declares every field of a record kind, closed: a field with no rule is refused when the record is sealed.
Each rule puts its field in one class.

| Class | In the signed statement | In the payload store |
|---|---|---|
| `kept` | the value, in clear | nothing |
| `pseudonym` | a per-leaf keyed tag `HMAC(k, JCS(value))` | the value, encrypted |
| `payload` | with `commit`, a per-leaf keyed commitment `HMAC(k_field, JCS(value))` | the value, encrypted |

Only structural metadata may be kept. `lint_schema` refuses a schema that keeps a personal field or a digest computed
over personal content, and one that keeps a field whose name reads as a digest (`sha256`, `digest`, `hash`,
`thumbprint`) unless the schema declares it structural (a digest over payload-blind data, such as the previous
record's line digest). Sealing also refuses a 64-hex-digit digest in a kept field that is not declared structural.

Every non-kept field names the role whose key covers it: `user`, `agent`, `sponsor`, `approver` or `session`.

### Several approvers: one subject per member

A subject key is one person's: destroying it erases that person and nobody else. A schema says which approver fields
list several people (an approval several people gave): the rule carries `members` (JSON `"members": true`, written
only when set). The identity profile defines `principals.approver` as one principal or a list of several, so
`lint_schema` refuses every rule that could seal that list under one key (`approver_list_undeclared:<path>`): a
non-kept rule on `principals.approver` that is not for the approver role with the flag, and a non-kept rule on the
whole `principals` block. It refuses the flag on a kept rule or a rule for another role
(`members_outside_approver:<path>`). The value's JSON type never decides how many people it names: a list under an
approver rule without the flag is one approver's own value (the roles they voted in, say) and seals whole under the
`approver` key.

A list under a declared rule is sealed per member. Member `n` of the list is the field `<path>.<n>` (a rule names the
list's path; the position is the last segment), covered by the subject `approver.<n>` and its own key, in its own
ciphertext group (`approver.<n>`, class). The caller passes one key per member under `approver.0`, `approver.1`, and
so on; member `n` of every declared list in one record is the same person. Erasing one approver is destroying that
member's key: the others still open, and the erased member reads as null in its place so the positions hold. The
erasure block shows how many approvers the record has: one `<path>.<n>` entry and one ciphertext group per member.

`seal` refuses with `field_names_several_subjects` whatever would put several people under one key: a member with no
key of its own, two members passed the same key bytes (destroying it would erase both, and its holder reads both),
two declared lists of different lengths in one record (member `n` would not be one person), and a record with a
declared list that also seals a field under the one `approver` key (in such a record that key is nobody in
particular). An empty list names no subject and is refused (`approver_list_empty`). `check_block` refuses a member
field whose subject is another member's, or a list whose members are not `0` to `N-1` (`roles_malformed`). That two
lists of one length name their people in one order stays the caller's duty: `seal` cannot see who is behind a key.

A schema may also fix the plaintext size of a class (`fixed`, class to bytes). Every ciphertext of that class then
holds exactly that many plaintext bytes, whoever it covers, and a larger plaintext is refused at seal time
(`payload_over_fixed_size`). Use it where the value inside identifies its subject by length: an approver's vote,
whose name and principal would otherwise move the payload across a 256-byte boundary and re-link the votes of one
approver after the approver's key is destroyed. `lint_schema` refuses a fixed size on the `kept` class or one that
is not a positive multiple of 256 (`fixed_size_malformed:<class>:<bytes>`), a class fixed twice
(`fixed_size_duplicate:<class>`), and a schema that fixes one class while another class it uses stays padded
(`fixed_size_partial:<class>`), since that ciphertext's length is the same channel.

## Keys and bytes

All keys are derived from a 32-byte subject key with HKDF-SHA256, salt `probity-record-envelope/v2`, info
`label 0x00 leaf-id 0x00 path`, where the leaf id is 16 random bytes per record.

- Pseudonym tag key: label `pseudonym`, the field path.
- Field commitment key `k_field`: label `field-commitment`, the field path.
- Statement subject: label `subject-commitment`, empty path; the in-toto subject digest is the tag of the call.
- Payload key: label `payload/<class>`, path = the role.
- Reference: label `reference/<label>`, empty path; `reference(key, label, leaf, value)` is the tag of the value.

The fields of one role and one class are encrypted together with AES-256-GCM: the plaintext is the JCS object of
those fields, padded with spaces to a multiple of 256 bytes, or to exactly the size the schema fixes for the class;
the AAD is the JCS of `{"class", "format", "leaf",
"schema", "subject"}`. A blob is `nonce (12 bytes) || ciphertext`, and the signed statement carries only its
SHA-256. Tags and commitments are per leaf, so equal values in two records do not link.

The `erasure` block of the signed predicate holds `format`, `leaf`, `schema`, `classes`, `roles`, `commitments`,
`pseudonyms`, `ciphertexts` (`bytes`, `class`, `sha256`, `subject`) and `subjectRole`. `check_block` refuses a
block whose ciphertexts do not cover exactly the (role, class) pairs its fields need, and a `bytes` that is not an
integer of at least 28 (the nonce and the GCM tag). It also refuses a block that names no schema
(`schema_malformed`), and one in which a field's path is another's or continues it, such as `a` beside `a.b`
(`field_inside_field`): a schema declares neither, and reading both back can lose one of the two signed values.

`open_sealed` refuses kept values that are not the block's kept fields (`kept_mismatch`) and a ciphertext that leaves out
a field the block puts in it (`ciphertext_field_missing`), so what it returns accounts for every field the block names.

`check_padding(schema, erasure)` lets a reader that holds the schema check, from the signed block alone and without
any key, that the writer padded: each ciphertext of a fixed class holds exactly the fixed size, every other one a
positive multiple of 256 (`ciphertext_size_not_fixed`, `ciphertext_not_padded`, `schema_mismatch`).

A schema's JSON form has the members `name`, `structural`, `fixed` (an object from class to bytes, `{}` when
nothing is fixed) and `rules`; each is required.

## Reading and erasing

`open_sealed` decrypts what the given keys open and checks every ciphertext digest, signed length
(`ciphertext_length_mismatch`), AEAD binding, pseudonym and commitment; a field whose subject key is absent reads as
erased, one whose blob is gone reads as missing, and any mismatch is refused with its code. Destroying a subject key
leaves the statement, its chain and its log proofs verifiable; a verifier reads such an assertion as `commitment
only, content erased at <time>`.

`disclose` releases one committed field: its value and `k_field`, never the subject key. `verify_disclosure` checks
it against the commitment.

## Erasing a subject inside the journal

`Journal.erase(predicate_type, subject_name, subject_digest, predicate, handles, *, expect_head=None)` appends the caller's own signed statement as an erase line. The journal adds the reserved member `erases = {"handles": [the handles, sorted], "keyStore": <the key store's provenance>}`, writes and fsyncs the line under the journal lock, and only then destroys each key. A destroy that fails is returned in `Erasure.incomplete`, never raised, and `Journal.finish_erasures()` destroys it later. A short write of the line raises before any key is destroyed, and an erase that creates the journal file syncs its directory first. `finish_erasures` destroys a key only for an erase line whose signature verifies under the journal's writer key: the root of the current signer (the root that certified a session key, else the signer's own key) or a record session key that root certified in the journal's key file, within its window. It judges every line before the first destroy; a line that does not verify destroys nothing and is listed in `Erasure.refused` (`erase_unverified`). The keys are destroyed on this call or any later call while the signer's root is the same root that signed the erase line; after `Journal.rotate` to a key under another root, a call refuses `erase_unverified` and destroys nothing until the signer is under that root again. An erase whose own line does not verify is refused `erase_unverified` before it is written. A value under an erased handle is refused (`subject_erased`) from the erase line on, whether or not its key is destroyed yet. Who may erase is the caller's rule: the line is signed by the journal's key, so a caller whose rule makes erasure a human act signs it with that human's key (an `SshAgentKey`, or `Journal.rotate` to one first).

An erase is refused with `ErasureRefused` (code `erasure_refused`) and nothing written when its handles are not an exact list or tuple of distinct handles, its type is one `verify_journal` re-checks in clear, no key store is given, an earlier erase line names a handle, or the store does not answer a key present. A line whose `erases` member is outside that form, or names an erased handle, stops the writer (`journal_line_unreadable`, reason `erases`) and fails `verify_journal` as `line_<n>:erasure_refused:<detail>`.

`verify_journal` reads a subject as `erased` only when a line whose signature verified erases it and the key store answers destroyed. A key that is merely gone is `key_destroyed_without_erasure`, a key still present after its erase line is `erasure_incomplete`, an erase on a line whose signature failed is `erase_unverified`, and with no key store an erased subject is `erase_declared`. A value reads `erased` when every subject of it is erased and `partly_erased` when the rest are live and it opens under their keys. A value is `unopened` when a subject of it is in any other state, `refused` when a line at or before its own erases a subject of it or it does not open under its live keys, and otherwise `not_opened` when no key store is given. A value with no subject (every field kept in clear) has nobody to erase: with a key store it reads `opened`, never `erased`.

## References inside signed bodies

A value inside a body its subject signs (an approver named in its own signed vote) cannot be pseudonymised after
signing. `reference(subject_key, label, leaf, value)` gives the writer a handle to put there instead: the same for
one key, label, leaf and value, unrelated across leaves and labels, and impossible to recompute or test against a
guessed value once the subject key is destroyed.

## The canary lint

`lint_schema` judges what a schema declares. `personal_traces(signed, personal)` judges what a writer actually
signed: given known personal values, it lists each one that shows in the signed bytes in clear (JSON text, escaped
either way for non-ASCII; a non-string value as its JCS text, case ignored) or as a plain SHA-256 of its UTF-8 bytes
(a string) or its JCS bytes, in hex of either case or in base64 or base64url, padded or not. Run it over a journal
written with canary values; a sealed journal should give `[]`, and the same records in v1 show what it finds.

## Vectors

`vectors/shared/erasure.json` (from `erasure_vectors.vectors()`) fixes keys, leaf ids and nonces, so another
implementation reproduces every byte. Schemas travel as JSON (`Schema.to_json`). The cases cover sealing (including
every refusal, and a fixed-size class), an approver list sealed per member and its refusals (S11 to S17, O13 to
O16; L6 for the `members` lint), opening with all keys, with a destroyed key, with a missing or swapped blob,
a changed leaf, tampered tags and malformed blocks, a signed length that is not the blob's, disclosure and its
verification, the schema lint, the padding check, references and the canary lint, and the erasability label.
