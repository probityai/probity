"""Mutation check of the renewal records: switch off each guard in turn; the renewal tests must turn red every time.

Run from packages/probity-records: ``uv run python scripts/mutate_renewal.py``. Exit 0 when every mutant is killed, 1
when one survives (the tests do not hold that guard) or its target text is not in the module exactly once, 2 when
the unmutated tests are not green. A mutant whose tests do not finish within the time bound (a walk that no longer
stops on a cyclic body) counts as killed: the tests did not pass.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

MODULE = Path("src/probity_records/renewal.py")
TESTS = ["tests/test_renewal.py", "tests/test_renewal_epoch.py", "tests/test_renewal_refusal.py",
         "tests/test_renewal_rotation.py"]
BOUND_S = 300


def _members_first(kind: str, name: str) -> tuple[str, str]:
    """A reader's type check, then its member check, as the module writes them; and the mutant that swaps the two."""
    check_type = f'    _check_type(body, {name}_TYPE, "renewal_{kind}_members_invalid", "renewal_{kind}_type_invalid")\n'
    check_members = (
        f"    if set(body) != _{name}:\n"
        f'        raise RenewalError("renewal_{kind}_members_invalid", f"members are exactly {{sorted(_{name})}}")\n'
    )
    return check_type + check_members, check_members + check_type


MUTANTS = {
    # the log's facts
    "facts-keep-closed-epoch": (
        "        return req.epoch < self.epoch or (req.epoch == self.epoch and",
        "        return (req.epoch == self.epoch and",
    ),
    "facts-keep-behind-log": (
        "        return req.epoch < self.epoch or (req.epoch == self.epoch and req.issued_at < self.newest_ms - self.skew_ms)",
        "        return req.epoch < self.epoch",
    ),
    "facts-hide-judged": (
        "        if req.digest in self.judged:\n            return False",
        "        if False:\n            return False",
    ),
    "facts-unvalidated": (
        (
            '        _int(self.epoch, "epoch"), _int(self.newest_ms, "newest_ms"), _int(self.skew_ms, "skew_ms")\n'
            "        if not isinstance(self.judged, frozenset):\n"
            '            raise RenewalError("renewal_digest_invalid", "judged is a set of digests")\n'
            "        for digest in self.judged:\n"
            '            _digest(digest, "a judged request")\n'
        ),
        "        pass\n",
    ),
    # the key current at each counter
    "signer-any-counter": (
        "    candidates = [c for c in certs if c.counter == current and c.covers(shaped.issued_at)]",
        "    candidates = [c for c in certs if c.covers(shaped.issued_at)]",
    ),
    "chain-sibling-counter-unchecked": (
        "        if any(r.counter != length + 1 for r in siblings):",
        "        if len(siblings) == 1 and siblings[0].counter != length + 1:",
    ),
    "chain-retired-key-renews": (
        "        if current is None or any(raw_public(signer[r.digest].key) != raw_public(current.key) for r in siblings):",
        "        if current is not None and any(raw_public(signer[r.digest].key) != raw_public(current.key) for r in siblings):",
    ),
    "chain-compares-certificates": (
        "any(raw_public(signer[r.digest].key) != raw_public(current.key) for r in siblings)",
        "any(signer[r.digest].digest != current.digest for r in siblings)",
    ),
    "chain-unnamed-certificate-ignored": (
        "        unnamed = sorted(d for d, c in certified.items() if raw_public(c.key) != nxt.successor)",
        "        unnamed: list[str] = []",
    ),
    "chain-rotation-keeps-key": ("        if nxt.successor is not None:\n", "        if False:\n"),
    # dead requests
    "chain-keeps-dead": ("        if not dead(shaped):\n", "        if True:\n"),
    "fork-refusals-late": (
        (
            "    dead = _set_aside(refusals, facts, roots, a.instance)  # every refusal is opened, so a forged one is "
            "never ignored\n"
            "    if a.instance != b.instance or a.previous != b.previous or a.digest == b.digest:\n"
            "        return None\n"
        ),
        (
            "    if a.instance != b.instance or a.previous != b.previous or a.digest == b.digest:\n"
            "        return None\n"
            "    dead = _set_aside(refusals, facts, roots, a.instance)\n"
        ),
    ),
    "fork-keeps-dead": ("    if dead(a) or dead(b):\n", "    if False:\n"),
    "fork-counters-unchecked": ("    if a.counter != b.counter:\n", "    if False:\n"),
    "dead-any-code": (
        '        if body["instance"] == instance and body["code"] in DEAD_CODES:',
        '        if body["instance"] == instance:',
    ),
    "refusal-instance-ignored": (
        '        if body["instance"] == instance and body["code"] in DEAD_CODES:',
        '        if body["code"] in DEAD_CODES:',
    ),
    # the refusal record
    "refusal-code-open": (
        '    if not isinstance(body["code"], str) or body["code"] not in REFUSAL_CODES:',
        '    if not isinstance(body["code"], str):',
    ),
    "writer-code-open": (
        (
            '            "requestDigest": request_digest, "type": REFUSAL_TYPE}  # fmt: skip\n'
            "    _string_names(body)\n    check_refusal_body(body)\n"
        ),
        (
            '            "requestDigest": request_digest, "type": REFUSAL_TYPE}  # fmt: skip\n'
            "    _string_names(body)\n"
        ),
    ),
    "refusal-root-unchecked": (
        (
            "            root.verify(sig, message)\n"
            "        except InvalidSignature:\n"
            "            continue\n"
            '        if body["authority"] != key_id(root):\n'
            '            raise RenewalError("renewal_authority_mismatch", "authority names another key")\n'
            "        return body\n"
            '    raise RenewalError("renewal_signature_unverified", "no pinned root signed the refusal")'
        ),
        (
            "            pass\n"
            "        except InvalidSignature:\n"
            "            continue\n"
            '        if body["authority"] != key_id(root):\n'
            '            raise RenewalError("renewal_authority_mismatch", "authority names another key")\n'
            "        return body\n"
            '    raise RenewalError("renewal_signature_unverified", "no pinned root signed the refusal")'
        ),
    ),
    # type before members, in every reader
    **{
        f"{kind}-type-before-members": _members_first(kind, name)
        for kind, name in (
            ("request", "REQUEST"),
            ("grant", "GRANT"),
            ("certificate", "CERTIFICATE"),
            ("refusal", "REFUSAL"),
        )
    },
    # a null type read as a missing one: the members code, where the type code is the rule
    "type-null-read-as-missing": (
        '    if not isinstance(body, Mapping) or "type" not in body:',
        '    if not isinstance(body, Mapping) or body.get("type") is None:',
    ),
    # every member of every record is read before any signature
    "certificate-authority-unread": (
        '    _text(body["authority"], "authority")\n    check_model(body["model"])\n',
        '    check_model(body["model"])\n',
    ),
    "grant-authority-unread": (
        '    _text(body["authority"], "authority")\n    signed = body["certificate"]\n',
        '    signed = body["certificate"]\n',
    ),
    "refusal-authority-unread": (
        '    _text(body["authority"], "authority")\n    return dict(body)\n',
        "    return dict(body)\n",
    ),
    "grant-certificate-unread": (
        '    if signed is not None:\n        check_certificate_body(_parts(signed)[0])\n',
        "",
    ),
    "request-domain-v1": (
        'REQUEST_DOMAIN = b"probity-instance-renewal-v2\\x00"',
        'REQUEST_DOMAIN = b"probity-instance-renewal-v1\\x00"',
    ),
    "grant-epoch-unchecked": (
        (
            '_int(body["issuedAt"], "issuedAt"), _int(body["epoch"], "epoch")\n    _text(body["instance"], "instance"), '
            '_digest(body["requestDigest"], "requestDigest")\n    lease'
        ),
        (
            '_int(body["issuedAt"], "issuedAt")\n    _text(body["instance"], "instance"), '
            '_digest(body["requestDigest"], "requestDigest")\n    lease'
        ),
    ),
    # the successor a grant certifies
    "successor-grant-unsigned": (
        "    body = open_grant(signed_grant, roots)\n",
        "    body = check_grant_body(_parts(signed_grant)[0])\n",
    ),
    "body-shared-with-input": (
        '    return copy.deepcopy(dict(signed["body"])), unb64(signed["sig"])',
        '    return dict(signed["body"]), unb64(signed["sig"])',
    ),
    "successor-request-unbound": (
        '    if (body["requestDigest"], body["instance"], body["counter"]) != (req.digest, req.instance, req.counter):',
        "    if False:",
    ),
    "successor-unchecked": (
        "    if req.successor is None or raw_public(cert.key) != req.successor:",
        "    if req.successor is None:",
    ),
    "successor-counter-unchecked": (
        "    if cert.counter != req.counter or cert.instance != req.instance:",
        "    if cert.instance != req.instance:",
    ),
    "successor-instance-unchecked": (
        "    if cert.counter != req.counter or cert.instance != req.instance:",
        "    if cert.counter != req.counter:",
    ),
    "successor-missing-accepted": (
        (
            "        if req.successor is not None:\n"
            '            raise RenewalError("renewal_grant_successor_mismatch", "the request names a successor and the grant'
        ),
        (
            "        if False:\n"
            '            raise RenewalError("renewal_grant_successor_mismatch", "the request names a successor and the grant'
        ),
    ),
    # member names JCS would print as strings
    "renewal-keys-open": ("                if not isinstance(name, str):\n", "                if False:\n"),
    "names-depth-unbounded": (
        "        if isinstance(item, (Mapping, list, tuple)) and level > _MAX_DEPTH:",
        "        if False:",
    ),
}


def green() -> bool:
    try:
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *TESTS],
            capture_output=True,
            text=True,
            check=False,
            timeout=BOUND_S,
        )
    except subprocess.TimeoutExpired:
        return False
    return done.returncode == 0


def main() -> int:
    original = MODULE.read_text(encoding="utf-8")
    if not green():
        print("CONTROL red: the unmutated tests fail")
        return 2
    survived = []
    try:
        for name, (old, new) in MUTANTS.items():
            if original.count(old) != 1:
                print(f"MUTANT {name}: the target text is not in the module exactly once")
                survived.append(name)
                continue
            MODULE.write_text(original.replace(old, new), encoding="utf-8")
            killed = not green()
            print(f"MUTANT {name}: {'killed' if killed else 'SURVIVED'}")
            if not killed:
                survived.append(name)
    finally:
        MODULE.write_text(original, encoding="utf-8")
    print(f"MUTATION {len(MUTANTS) - len(survived)} of {len(MUTANTS)} killed; survived={survived}")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
