"""Write the delegation_chain_binding/v1 vectors, the worked example and the identity-digest subset.

    python scripts/gen-delegation-chain-vectors.py           # write
    python scripts/gen-delegation-chain-vectors.py --check   # exit 1 if any written byte differs

Every expectation here is authored, never read from the verifier. The fingerprints are computed the way a producer
would compute them for these samples, with ``json.dumps`` over sorted keys and no whitespace: for ASCII member names,
strings and integers inside the exact range those bytes are RFC 8785. The verifier computes them with its own RFC
8785 serializer after an identity-domain admission, so the two implementations meet only in the vectors. The
chain is the three-hop chain of the OCSF delegation samples: a root with two approvers, a middle node and a leaf
whose scopes narrow at each hop.

The identity-digest subset is copied from ``packages/probity-records/vectors/shared/identity_digests.json`` (the
one home of the identity digests) with the source's SHA-256 pinned, so the verifier's fingerprint is held to the
same rule set without importing probity-records, which depends on this package.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests" / "data" / "delegation-chain-binding"
EXAMPLE = ROOT / "examples" / "delegation-chain-binding"
IDENTITY_SOURCE = ROOT.parent / "probity-records" / "vectors" / "shared" / "identity_digests.json"
CLAIM_TYPE = "delegation_chain_binding/v1"
ISSUER = "https://sts.example.com"
AUDIENCE = "https://api.payments.example.com"
RECORD_UID = "evt-leaf-1"
REFUSED = "refused"


def encoded(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def producer_digest(delegation: dict[str, Any]) -> bytes:
    """What a producer names: SHA-256 over the sorted compact JSON of the parent without its Date/Time siblings."""
    covered = {k: v for k, v in delegation.items() if k not in ("created_time_dt", "expiration_time_dt")}
    text = json.dumps(covered, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).digest()


def fingerprint(parent: dict[str, Any], encoding: str = "absent") -> dict[str, Any]:
    digest = producer_digest(parent)
    record: dict[str, Any] = {"algorithm_id": 3, "algorithm": "SHA-256", "serialization_id": 2,
                              "serialization": "JCS", "value": digest.hex()}
    if encoding == "absent-upper":
        record.update(value=digest.hex().upper())
    elif encoding == "hex":
        record.update(encoding_id=1, encoding="Hex")
    elif encoding == "hex-upper":
        record.update(encoding_id=1, encoding="Hex", value=digest.hex().upper())
    elif encoding == "base64":
        record.update(encoding_id=2, encoding="Base64", value=base64.b64encode(digest).decode("ascii"))
    elif encoding == "base64url":
        # RFC 4648 section 5 with the section 3.2 padding: OCSF cites RFC 4648 and states no exception.
        record.update(encoding_id=3, encoding="Base64URL", value=base64.urlsafe_b64encode(digest).decode("ascii"))
    return record


def unreadable_fingerprints(parent: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Fingerprints of ``parent`` this claim cannot read (algorithm, serialization or encoding), by name."""
    covered = {k: v for k, v in parent.items() if k not in ("created_time_dt", "expiration_time_dt")}
    text = json.dumps(covered, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    hex_value = producer_digest(parent).hex()
    sha256_jcs = {"algorithm_id": 3, "algorithm": "SHA-256", "serialization_id": 2, "serialization": "JCS"}
    return {
        "sha1": {"algorithm_id": 2, "algorithm": "SHA-1", "serialization_id": 2, "serialization": "JCS",
                 "encoding_id": 1, "encoding": "Hex", "value": hashlib.sha1(text, usedforsecurity=False).hexdigest()},
        "sha512": {"algorithm_id": 4, "algorithm": "SHA-512", "serialization_id": 2, "serialization": "JCS",
                   "encoding_id": 1, "encoding": "Hex", "value": hashlib.sha512(text).hexdigest()},
        "serialization-absent": {"algorithm_id": 3, "algorithm": "SHA-256", "value": hex_value},
        "serialization-other": {**sha256_jcs, "serialization_id": 99, "serialization": "canonical-cbor",
                                "value": hex_value},
        "encoding-unknown": {**sha256_jcs, "encoding_id": 0, "encoding": "Unknown", "value": hex_value},
        "encoding-other": {**sha256_jcs, "encoding_id": 99, "encoding": "z-base-32", "value": "ybndrfg8"},
        "prefixed-no-encoding": {**sha256_jcs, "value": "sha256:" + hex_value},
    }


def widened_root(root: dict[str, Any]) -> dict[str, Any]:
    """The impostor: the root's uid and issuer with wider scopes, no audience and a later expiry."""
    widened = copy.deepcopy(root)
    widened["scopes"] = [*widened["scopes"], "admin:*"]
    widened["expiration_time"] += 10**9
    del widened["audience"]
    return widened


def sibling(parent_fingerprint: dict[str, Any] | None, uid: str = "dl-mid-2") -> dict[str, Any]:
    """Another child of the root, ``dl-root-1``, naming it by ``parent_fingerprint`` (or by uid only, when None)."""
    child: dict[str, Any] = {"uid": uid, "issuer_uid": ISSUER, "audience": AUDIENCE, "parent_uid": "dl-root-1",
                             "scopes": ["orders:read"], "created_time": 1795000060000,
                             "expiration_time": 1795003660000}
    if parent_fingerprint is not None:
        child["parent_fingerprint"] = parent_fingerprint
    return child


def fabricated_leaf(parent: dict[str, Any]) -> dict[str, Any]:
    """A leaf holding admin:*, bound by fingerprint to ``parent`` under the root's uid."""
    return {"uid": "dl-leaf-1", "issuer_uid": ISSUER, "audience": AUDIENCE, "parent_uid": "dl-root-1",
            "parent_fingerprint": fingerprint(parent), "scopes": ["admin:*"], "created_time": 1795000120000,
            "expiration_time": 1795000420000}


def chain() -> dict[str, dict[str, Any]]:
    common = {"issuer_uid": ISSUER, "audience": AUDIENCE}
    root = {"uid": "dl-root-1", **common, "scopes": ["orders:read", "orders:write", "refunds:create"],
            "created_time": 1795000000000, "expiration_time": 1795086400000,
            "approvers": [{"uid": "u-1001", "name": "approver-one"}, {"uid": "u-1002", "name": "approver-two"}]}
    middle = {"uid": "dl-mid-1", **common, "parent_uid": root["uid"], "parent_fingerprint": fingerprint(root),
              "scopes": ["orders:read", "refunds:create"], "created_time": 1795000060000,
              "expiration_time": 1795003660000}
    leaf = {"uid": "dl-leaf-1", **common, "parent_uid": middle["uid"], "parent_fingerprint": fingerprint(middle),
            "scopes": ["refunds:create"], "created_time": 1795000120000, "expiration_time": 1795000420000}
    return {"root": root, "middle": middle, "leaf": leaf}


def relink(nodes: dict[str, dict[str, Any]], encoding: dict[str, str] | None = None) -> dict[str, dict[str, Any]]:
    """Recompute each child's fingerprint over its (changed) parent, root first, as an honest issuer would."""
    encoding = encoding or {}
    for child, parent in (("middle", "root"), ("leaf", "middle")):
        if "parent_fingerprint" in nodes[child]:
            nodes[child]["parent_fingerprint"] = fingerprint(nodes[parent], encoding.get(child, "absent"))
    return nodes


def event(uid: str, delegation: dict[str, Any] | None, time: int) -> dict[str, Any]:
    record: dict[str, Any] = {
        "activity_id": 1, "category_uid": 6, "class_uid": 6003, "severity_id": 1, "time": time,
        "type_uid": 600301,
        "metadata": {"uid": uid, "version": "1.11.0-dev", "profiles": ["ai_operation"],
                     "product": {"name": "sample-gateway", "vendor_name": "example"}},
        "api": {"operation": "refunds.create"},
    }
    if delegation is not None:
        record["delegation"] = delegation
    return record


def export(nodes: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """One event under each delegation, the leaf's event last: the audit record."""
    out = []
    for name, uid, time in (("root", "evt-root-1", 1795000010000), ("middle", "evt-mid-1", 1795000070000),
                            ("leaf", RECORD_UID, 1795000130000)):
        if name in nodes:
            out.append(event(uid, nodes[name], time))
    return out


# -- the cases ------------------------------------------------------------------------------------------------

Case = tuple[str, str, dict[str, Any], Any, dict[str, Any]]


def _over_scoped(nodes: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    nodes["leaf"]["scopes"] = ["orders:write", "refunds:create"]
    return nodes


def _widened_middle(nodes: dict[str, dict[str, Any]]) -> dict[str, Any]:
    widened = copy.deepcopy(nodes["middle"])
    widened["scopes"] = ["orders:read", "orders:write", "refunds:create"]
    return widened


def _edit(change: Callable[[dict[str, dict[str, Any]]], Any]) -> list[dict[str, Any]]:
    nodes = chain()
    result = change(nodes)
    return result if isinstance(result, list) else export(nodes)


def cases() -> list[Case]:
    pin = {"issuer_uid": ISSUER}
    ok = ("supported", "chain_bound_and_narrowing")
    out: list[Case] = []

    def add(name: str, description: str, expected: tuple[str, str] | str, events: Any,
            root: dict[str, Any] | None = None, record_uid: str = RECORD_UID) -> None:
        expectation = ({"decision": REFUSED} if expected == REFUSED
                       else {"decision": expected[0], "reason": expected[1]})
        assessment = {"claim_type": CLAIM_TYPE, "events": "events", "record_uid": record_uid,
                      "root": root or pin}
        out.append((name, description, expectation, events, assessment))

    add("bound-chain", "three hops, each bound to its parent and narrower in scope and expiry", ok, export(chain()))

    def datetime_siblings(nodes):
        for node in nodes.values():
            node["created_time_dt"] = "2026-11-18T08:26:40.000Z"
            node["expiration_time_dt"] = "2026-11-19T08:26:40.000Z"
        relink(nodes)
    add("datetime-siblings-outside-the-fingerprint",
        "every delegation carries the Date/Time profile siblings; they are not covered, so the chain stays bound",
        ok, _edit(datetime_siblings))

    def repeated(nodes):
        events = export(nodes)
        return [event("evt-root-2", nodes["root"], 1795000011000), event("evt-mid-2", nodes["middle"], 1795000071000),
                *events]
    add("one-delegation-on-several-events", "the root and middle delegations ride on two events each", ok,
        _edit(repeated))

    add("hex-upper-case", "the leaf names its parent in upper-case hex with encoding_id Hex", ok,
        _edit(lambda nodes: relink(nodes, {"leaf": "hex-upper"})))
    add("base64-encodings", "the middle names the root in Base64 and the leaf names the middle in Base64URL, each "
        "padded as RFC 4648 section 3.2 requires", ok,
        _edit(lambda nodes: relink(nodes, {"middle": "base64", "leaf": "base64url"})))

    def float_twin(over_scoped):
        def change(nodes):
            nodes["middle"]["approvers"] = [{"uid": "u-2001", "name": "approver-mid", "type_id": 1}]
            relink(nodes)
            if over_scoped:
                _over_scoped(nodes)
            twin = copy.deepcopy(nodes["middle"])
            twin["approvers"][0]["type_id"] = 1.0
            return [event("evt-mid-0", twin, 1795000065000), *export(nodes)]
        return change
    add("float-twin-before-the-bound-parent",
        "a copy of the middle that writes an approver's type_id 1 as 1.0 comes first; RFC 8785 writes both alike, "
        "but they are two objects, and the leaf's fingerprint still selects the real middle", ok,
        _edit(float_twin(False)))

    def dt_twin(nodes):
        twin = copy.deepcopy(nodes["root"])
        twin["expiration_time_dt"] = "2026-11-19T08:26:40.000Z"
        return [event("evt-root-0", twin, 1795000005000), event(RECORD_UID, nodes["root"], 1795000010000)]
    add("record-delegation-beside-its-own-copy",
        "the record's delegation is the pinned root, and another event carries the same root with a Date/Time "
        "sibling added: one delegation", ("supported", "record_delegation_is_pinned_root"), _edit(dt_twin),
        {"issuer_uid": ISSUER, "uid": "dl-root-1"})

    def unscoped_root(nodes):
        del nodes["root"]["audience"]
        relink(nodes)
    add("parent-without-audience", "the root names no audience (an unscoped delegation); its children may name one",
        ok, _edit(unscoped_root))

    def equal_expiry(nodes):
        nodes["leaf"]["expiration_time"] = nodes["middle"]["expiration_time"]
    add("expiry-equal-to-parent", "the leaf expires at the same instant as its parent", ok, _edit(equal_expiry))

    add("root-uid-pinned", "the consumer pins the root's issuer and uid", ok, export(chain()),
        {"issuer_uid": ISSUER, "uid": "dl-root-1"})

    def single(nodes):
        root = nodes["root"]
        return [event(RECORD_UID, root, 1795000010000)]
    add("record-under-the-pinned-root", "the record's delegation is itself the root the consumer pins by uid",
        ("supported", "record_delegation_is_pinned_root"), _edit(single), {"issuer_uid": ISSUER, "uid": "dl-root-1"})
    add("record-under-a-root-unpinned-by-uid",
        "the record's delegation names no parent and the consumer pins only the issuer: a record whose parent link "
        "was removed would look the same", ("not_established", "record_is_root_unpinned"), _edit(single))

    # -- contradictions -------------------------------------------------------------------------------------
    add("over-scoped-leaf", "the leaf holds orders:write, which its bound parent lacks",
        ("contradicted", "scope_widened"), _edit(_over_scoped))
    add("float-twin-hides-no-contradiction",
        "the over-scoped leaf, with a copy of its middle that writes an approver's type_id 1 as 1.0 first in the "
        "export: the copy is another object, so the real middle is still bound and the leaf still widens",
        ("contradicted", "scope_widened"), _edit(float_twin(True)))

    def beside(nodes):
        _over_scoped(nodes)
        return [event("evt-mid-0", _widened_middle(nodes), 1795000065000), *export(nodes)]
    add("widened-copy-beside-the-real-parent",
        "a widened copy of the middle (same uid) comes first in the export; the leaf's fingerprint selects the real "
        "middle, against which the leaf is over-scoped", ("contradicted", "scope_widened"), _edit(beside))

    def audience(nodes):
        nodes["leaf"]["audience"] = "https://api.ledger.example.com"
    add("audience-outside-parent", "the leaf names another relying party than its parent",
        ("contradicted", "audience_outside_parent"), _edit(audience))

    def expiry(nodes):
        nodes["leaf"]["expiration_time"] = 1795003660001
    add("expiry-extended", "the leaf expires one millisecond after its parent",
        ("contradicted", "expiry_extended"), _edit(expiry))

    def above_open(nodes):
        del nodes["leaf"]["expiration_time"]
        nodes["middle"]["scopes"] = ["orders:read", "refunds:create", "payouts:create"]
        relink(nodes)
    add("contradiction-above-an-open-hop",
        "the leaf has no expiry to compare, and the middle holds a scope the root lacks; the contradiction decides",
        ("contradicted", "scope_widened"), _edit(above_open))

    # -- open -----------------------------------------------------------------------------------------------
    def widened_only(nodes):
        _over_scoped(nodes)
        return [event("evt-root-1", nodes["root"], 1795000010000), event("evt-mid-1", _widened_middle(nodes),
                1795000070000), event(RECORD_UID, nodes["leaf"], 1795000130000)]
    add("widened-copy-of-the-parent",
        "the export holds only a widened copy of the middle; the over-scoped leaf would pass against it, but its "
        "fingerprint names the real middle", ("not_established", "parent_differs"), _edit(widened_only))

    def rewritten_root(nodes):
        nodes["root"]["approvers"] = [{"uid": "u-9999", "name": "approver-other"}]
    add("rewritten-root", "the root's approvers are rewritten; the middle's fingerprint names the original root",
        ("not_established", "parent_differs"), _edit(rewritten_root))

    def relinked_middle(nodes):
        nodes["root"]["approvers"] = [{"uid": "u-9999", "name": "approver-other"}]
        nodes["middle"]["parent_fingerprint"] = fingerprint(nodes["root"])
    add("relinked-middle", "the middle is re-linked to a rewritten root, which changes the middle the leaf named",
        ("not_established", "parent_differs"), _edit(relinked_middle))

    def reordered(nodes):
        nodes["middle"]["scopes"] = ["refunds:create", "orders:read"]
    add("reordered-parent-array", "the export lists the middle's scopes in another order than the issuer did",
        ("not_established", "parent_differs"), _edit(reordered))

    def out_of_domain(nodes):
        nodes["middle"]["risk_score"] = 0.5
        relink(nodes)
    add("parent-outside-the-identity-domain",
        "the middle carries a fractional number; it has no fingerprint, though its sorted compact JSON is the value "
        "the leaf names", ("not_established", "parent_differs"), _edit(out_of_domain))

    def absent(nodes):
        del nodes["middle"]
    add("parent-absent", "the export holds no delegation with the leaf's parent_uid",
        ("not_established", "parent_absent"), _edit(absent))

    def unbound(nodes):
        del nodes["leaf"]["parent_fingerprint"]
    add("parent-unbound", "the leaf names its parent by uid only, as OCSF producers write it today",
        ("not_established", "parent_unbound"), _edit(unbound))

    def sha1(nodes):
        nodes["leaf"]["parent_fingerprint"].update(
            algorithm_id=2, algorithm="SHA-1",
            value=hashlib.sha1(json.dumps(nodes["middle"], sort_keys=True, separators=(",", ":")).encode(),
                               usedforsecurity=False).hexdigest())
    add("sha1-fingerprint", "the leaf's fingerprint is SHA-1", ("not_established", "fingerprint_algorithm_unsupported"),
        _edit(sha1))

    def no_serialization(nodes):
        del nodes["leaf"]["parent_fingerprint"]["serialization_id"]
        del nodes["leaf"]["parent_fingerprint"]["serialization"]
    add("serialization-unstated", "the leaf's fingerprint does not say the parent was serialized as JCS",
        ("not_established", "fingerprint_serialization_unsupported"), _edit(no_serialization))

    def other_encoding(nodes):
        nodes["leaf"]["parent_fingerprint"].update(encoding_id=99, encoding="z-base-32")
    add("encoding-other", "the leaf's fingerprint is in an encoding OCSF does not name",
        ("not_established", "fingerprint_encoding_unsupported"), _edit(other_encoding))

    def prefixed(nodes):
        value = nodes["leaf"]["parent_fingerprint"]["value"]
        nodes["leaf"]["parent_fingerprint"]["value"] = "sha256:" + value
    add("prefixed-value-without-encoding",
        "the leaf's fingerprint value carries a sha256: prefix and no encoding_id, so it is not a hex value",
        ("not_established", "fingerprint_encoding_unsupported"), _edit(prefixed))

    def no_scopes(nodes):
        del nodes["leaf"]["scopes"]
    add("child-without-scopes", "the leaf lists no scopes", ("not_established", "scopes_not_comparable"),
        _edit(no_scopes))

    def no_audience(nodes):
        del nodes["leaf"]["audience"]
    add("child-without-audience", "the leaf names no audience while its parent names one",
        ("not_established", "audience_not_comparable"), _edit(no_audience))

    def no_expiry(nodes):
        del nodes["leaf"]["expiration_time"]
    add("child-without-expiry", "the leaf has no expiration_time", ("not_established", "expiry_not_comparable"),
        _edit(no_expiry))

    def repeated_uid(nodes):
        nodes["root"]["uid"] = "dl-leaf-1"
        nodes["middle"]["parent_uid"] = "dl-leaf-1"
        relink(nodes)
    add("chain-uid-repeated", "the middle's parent carries the leaf's uid: the walk would pass one uid twice",
        ("not_established", "chain_uid_repeated"), _edit(repeated_uid))

    pin_uid = {"issuer_uid": ISSUER, "uid": "dl-root-1"}
    reused = ("not_established", "root_uid_reused")
    unreadable = ("not_established", "root_fingerprint_unreadable")

    def impostor_root(nodes):
        return [event("evt-root-1", nodes["root"], 1795000010000),
                event(RECORD_UID, widened_root(nodes["root"]), 1795000130000)]
    add("record-delegation-differs-from-the-pinned-root",
        "the record's delegation names no parent and carries the pinned root's uid with wider scopes, no audience and "
        "a later expiry, while the real root rides on another event: the export binds the root's uid to two contents",
        reused, _edit(impostor_root), pin_uid)

    def number_type_twin(nodes):
        nodes["root"]["approvers"][0]["type_id"] = 1
        twin = copy.deepcopy(nodes["root"])
        twin["approvers"][0]["type_id"] = 1.0
        return [event("evt-root-1", twin, 1795000010000), event(RECORD_UID, nodes["root"], 1795000130000)]
    add("record-delegation-differs-from-the-pinned-root-by-number-type",
        "another event carries the root's uid with an approver's type_id 1 written as 1.0: RFC 8785 writes both "
        "alike, but they are two objects, so the export binds the root's uid to two contents", reused,
        _edit(number_type_twin), pin_uid)

    # -- the root: the export binds the root's uid to the root's content and nothing else -------------------
    def named_by(encoding_or_fingerprint, record=widened_root):
        def change(nodes):
            reference = (fingerprint(nodes["root"], encoding_or_fingerprint)
                         if isinstance(encoding_or_fingerprint, str) else encoding_or_fingerprint(nodes["root"]))
            return [event("evt-mid-2", sibling(reference), 1795000070000),
                    event(RECORD_UID, record(nodes["root"]), 1795000130000)]
        return change
    add("root-bound-elsewhere-by-a-sibling-fingerprint",
        "the record's delegation is a widened copy renamed to the root's uid; another child of the root names the "
        "real root's fingerprint, so the export binds the root's uid to other content", reused,
        _edit(named_by("absent")), pin_uid)
    add("root-bound-elsewhere-in-upper-case-hex",
        "the same, the other child naming the real root in upper-case Hex with encoding_id 1", reused,
        _edit(named_by("hex-upper")), pin_uid)
    add("root-bound-elsewhere-in-base64", "the same, the other child naming the real root in padded Base64", reused,
        _edit(named_by("base64")), pin_uid)
    add("root-bound-elsewhere-in-base64url", "the same, the other child naming the real root in padded Base64URL",
        reused, _edit(named_by("base64url")), pin_uid)
    add("root-named-by-its-own-child-in-base64url",
        "the record's delegation is the real root, and its other child names it in Base64URL: the same bytes, so "
        "nothing binds the root's uid to other content", ("supported", "record_delegation_is_pinned_root"),
        _edit(named_by("base64url", record=lambda root: root)), pin_uid)
    add("root-named-by-uid-only",
        "another child names the root's uid with no fingerprint: it binds no content, so it adds nothing",
        ("supported", "record_delegation_is_pinned_root"), _edit(named_by(lambda root: None)), pin_uid)
    add("root-named-by-an-unreadable-sibling-fingerprint",
        "another child names the root's uid with a SHA-512 fingerprint this claim cannot read: the export says "
        "something about the root the claim did not compare", unreadable,
        _edit(named_by(lambda root: unreadable_fingerprints(root)["sha512"])), pin_uid)
    add("root-named-by-a-prefixed-value-without-encoding",
        "another child names the root's uid with a sha256:-prefixed value and no encoding_id, which this claim "
        "cannot read", unreadable, _edit(named_by(lambda root: unreadable_fingerprints(root)["prefixed-no-encoding"])),
        pin_uid)

    def differing_and_unreadable(nodes):
        return [event("evt-mid-2", sibling(fingerprint(nodes["root"])), 1795000070000),
                event("evt-mid-3", sibling(unreadable_fingerprints(nodes["root"])["sha1"], "dl-mid-3"), 1795000071000),
                event(RECORD_UID, widened_root(nodes["root"]), 1795000130000)]
    add("root-bound-elsewhere-and-unreadable",
        "one child names the real root's fingerprint and another a SHA-1 one: other content takes precedence over "
        "an unread reference", reused, _edit(differing_and_unreadable), pin_uid)

    def outside_the_domain(nodes):
        ood = {**nodes["root"], "risk_score": 0.5}
        return [event("evt-mid-2", sibling(fingerprint(ood)), 1795000070000),
                event(RECORD_UID, ood, 1795000130000)]
    add("record-delegation-outside-the-domain-named-by-a-sibling",
        "the record's delegation carries a fractional number, so it has no fingerprint; another child names the "
        "producer's digest of it, which therefore names other content", reused, _edit(outside_the_domain), pin_uid)

    def fabricated_root(rides):
        def change(nodes):
            impostor = widened_root(nodes["root"])
            riding = {"root": [event("evt-root-1", nodes["root"], 1795000010000)],
                      "middle": [event("evt-mid-1", nodes["middle"], 1795000070000)], "none": []}[rides]
            return [*riding, event("evt-root-9", impostor, 1795000011000),
                    event(RECORD_UID, fabricated_leaf(impostor), 1795000130000)]
        return change
    add("fabricated-root-beside-the-genuine-root",
        "a leaf holding admin:* is bound by one hop to a widened root under the pinned uid, while the real root "
        "rides on another event: the export binds the root's uid to two contents", reused,
        _edit(fabricated_root("root")), pin_uid)
    add("fabricated-root-beside-a-genuine-child",
        "the same fabricated hop, with the real root absent and its real child, naming the real root, riding",
        reused, _edit(fabricated_root("middle")), pin_uid)
    add("fabricated-root-against-the-issuer-pin",
        "the fabricated hop beside the real root, against a pin that names the issuer only: the root's uid is still "
        "bound to two contents", reused, _edit(fabricated_root("root")))

    def widened_copy_rides(nodes):
        return [event("evt-root-9", widened_root(nodes["root"]), 1795000011000), *export(nodes)]
    add("bound-chain-beside-a-widened-root-copy",
        "the real bound chain, with a widened copy of the root under its uid riding on another event: the checker "
        "cannot tell which content the uid names", reused, _edit(widened_copy_rides), pin_uid)

    def widened_copy_follows(nodes):
        return [*export(nodes), event("evt-root-9", widened_root(nodes["root"]), 1795000140000)]
    add("bound-chain-then-a-widened-root-copy",
        "the real bound chain, then a widened copy of the root under its uid riding on the export's last event: "
        "the same reuse in the other order", reused, _edit(widened_copy_follows), pin_uid)

    def unreadable_sibling(nodes):
        return [event("evt-mid-2", sibling(unreadable_fingerprints(nodes["root"])["sha1"]), 1795000071000),
                *export(nodes)]
    add("bound-chain-with-an-unreadable-sibling",
        "the real bound chain, with another child of the root naming it by a SHA-1 fingerprint", unreadable,
        _edit(unreadable_sibling), pin_uid)

    content_pin = {**pin_uid, "sha256": producer_digest(chain()["root"]).hex()}
    add("root-content-pinned", "the consumer pins the root's issuer, uid and content digest", ok, export(chain()),
        content_pin)
    add("fabricated-root-against-a-content-pin",
        "the fabricated hop with no other copy of the root in the export, against a pin of the real root's content",
        ("not_established", "root_unpinned"), _edit(fabricated_root("none")), content_pin)
    add("record-under-a-root-pinned-by-content",
        "the record's delegation is the root, and the consumer pins its issuer and content digest with no uid",
        ("supported", "record_delegation_is_pinned_root"), _edit(single),
        {"issuer_uid": ISSUER, "sha256": content_pin["sha256"]})

    def impostor_alone(nodes):
        return [event(RECORD_UID, widened_root(nodes["root"]), 1795000130000)]
    add("impostor-against-a-content-pin",
        "the record's delegation is a widened copy renamed to the root's uid, alone in the export, against a pin of "
        "the real root's content", ("not_established", "root_unpinned"), _edit(impostor_alone), content_pin)
    add("widened-root-copy-against-a-content-pin",
        "the real bound chain beside a widened copy of the root under its uid, against a pin of the real root's "
        "issuer, uid and content digest: a pin on the content does not lift the reuse rule", reused,
        _edit(widened_copy_rides), content_pin)
    add("root-content-pin-not-lowercase-hex", "the consumer's root content digest is written in upper case", REFUSED,
        export(chain()), {**pin_uid, "sha256": content_pin["sha256"].upper()})

    add("root-of-another-issuer", "the consumer pins another issuer than the root's",
        ("not_established", "root_unpinned"), export(chain()), {"issuer_uid": "https://other-sts.example.com"})
    add("root-uid-not-pinned", "the consumer pins the issuer and another root uid",
        ("not_established", "root_unpinned"), export(chain()), {"issuer_uid": ISSUER, "uid": "dl-root-2"})

    def stripped(nodes):
        del nodes["leaf"]["parent_uid"]
        del nodes["leaf"]["parent_fingerprint"]
    add("record-whose-parent-link-was-removed",
        "the leaf's parent_uid and fingerprint are removed and every hop shares one issuer: it reads as a root, and "
        "the issuer pin alone cannot tell it from one", ("not_established", "record_is_root_unpinned"),
        _edit(stripped))
    add("parent-link-removed-against-a-pinned-root",
        "the same record against a pinned root uid: its delegation is not that root",
        ("not_established", "root_unpinned"), _edit(stripped), {"issuer_uid": ISSUER, "uid": "dl-root-1"})

    add("record-absent", "no event carries the record's metadata.uid", ("not_established", "record_absent"),
        export(chain()), record_uid="evt-missing")

    def reused(nodes):
        events = export(nodes)
        twin = copy.deepcopy(events[-1])
        twin["time"] += 1
        return [*events, twin]
    add("record-uid-reused", "two different events carry the record's metadata.uid",
        ("not_established", "record_uid_reused"), _edit(reused))

    def reused_by_number_type(nodes):
        events = export(nodes)
        twin = copy.deepcopy(events[-1])
        twin["severity_id"] = 1.0
        return [*events, twin]
    add("record-uid-reused-by-number-type",
        "two events carry the record's metadata.uid and differ only in severity_id 1 against 1.0, which RFC 8785 "
        "writes alike: they are two events", ("not_established", "record_uid_reused"), _edit(reused_by_number_type))

    def exported_twice(nodes):
        events = export(nodes)
        return [*events, copy.deepcopy(events[-1])]
    add("record-exported-twice", "the record event appears twice, identical: one event", ok, _edit(exported_twice))

    def without(nodes):
        events = export(nodes)
        del events[-1]["delegation"]
        return events
    add("record-without-delegation", "the record carries no delegation",
        ("not_established", "record_without_delegation"), _edit(without))

    # -- refused: no verdict ---------------------------------------------------------------------------------
    def foreign_shape(nodes):
        events = export(nodes)
        events[0]["delegation"] = {"actor_subject_uid": "agent-7", "chain": [
            {"audience": "workday-api", "scopes_granted": ["read_compensation"], "subject_uid": "agent-7",
             "timestamp": "1970-01-01T00:00:00+00:00", "ttl_seconds": 300}], "request": {"uid": "call-042"}}
        return events
    add("not-an-ocsf-delegation-object",
        "one event carries a delegation block of another shape (chain, scopes_granted, ttl_seconds), not the OCSF "
        "object", REFUSED, _edit(foreign_shape))

    def orphan_fingerprint(nodes):
        del nodes["leaf"]["parent_uid"]
    add("fingerprint-without-parent-uid", "the leaf carries parent_fingerprint and no parent_uid", REFUSED,
        _edit(orphan_fingerprint))

    def caption(nodes):
        nodes["leaf"]["parent_fingerprint"]["algorithm"] = "SHA-1"
    add("caption-disagrees-with-id", "the leaf's fingerprint says algorithm_id 3 and algorithm SHA-1", REFUSED,
        _edit(caption))

    def bad_hex(nodes):
        nodes["leaf"]["parent_fingerprint"].update(encoding_id=1, encoding="Hex", value="not-hex")
    add("hex-declared-not-hex", "the leaf's fingerprint declares Hex and holds no hex value", REFUSED, _edit(bad_hex))

    def off_the_walk(nodes):
        stray = {"uid": "dl-other-1", "issuer_uid": ISSUER, "parent_uid": "dl-root-1",
                 "parent_fingerprint": {"algorithm_id": 3, "serialization_id": 2, "encoding_id": 1, "value": "not-hex"}}
        return [event("evt-other-1", stray, 1795000080000), *export(nodes)]
    add("malformed-fingerprint-off-the-walk",
        "a delegation the record's chain never reaches declares Hex and holds no hex value", REFUSED,
        _edit(off_the_walk))

    def prefixed_hex(nodes):
        fingerprint = nodes["leaf"]["parent_fingerprint"]
        fingerprint.update(encoding_id=1, encoding="Hex", value="sha256:" + fingerprint["value"])
    add("prefixed-value-declared-hex",
        "the leaf's fingerprint declares Hex and its value carries a sha256: prefix, which Hex cannot hold", REFUSED,
        _edit(prefixed_hex))

    def unpadded_url(nodes):
        fingerprint = nodes["leaf"]["parent_fingerprint"]
        fingerprint.update(encoding_id=3, encoding="Base64URL",
                           value=base64.urlsafe_b64encode(bytes.fromhex(fingerprint["value"])).decode().rstrip("="))
    add("base64url-without-padding",
        "the leaf's fingerprint declares Base64URL and drops the padding RFC 4648 section 3.2 requires", REFUSED,
        _edit(unpadded_url))

    def null_delegation(nodes):
        events = export(nodes)
        events[0]["delegation"] = None
        return events
    add("delegation-null-on-another-event",
        "an event the chain never reaches carries delegation null: OCSF has no null value, so it is no delegation "
        "object", REFUSED, _edit(null_delegation))

    def empty_scope(nodes):
        nodes["root"]["scopes"] = [*nodes["root"]["scopes"], ""]
        relink(nodes)
    add("empty-scope-label-in-the-root",
        "the root lists an empty scope label: the claim reads every string it types as nonempty, so the export is "
        "refused, as an empty uid or audience is", REFUSED, _edit(empty_scope))

    def datetime_not_a_datetime(nodes):
        nodes["middle"]["expiration_time_dt"] = "2026-11-19T08:26:40.000Z\n"
    add("datetime-sibling-not-a-datetime",
        "the middle's expiration_time_dt ends in a newline, which OCSF datetime_t does not match", REFUSED,
        _edit(datetime_not_a_datetime))

    def short_base64(nodes):
        nodes["leaf"]["parent_fingerprint"].update(encoding_id=2, encoding="Base64",
                                                   value=base64.b64encode(b"\x00" * 20).decode("ascii"))
    add("base64-not-a-sha256", "the leaf's Base64 value decodes to 20 bytes", REFUSED, _edit(short_base64))

    def extra_member(nodes):
        nodes["leaf"]["parent_fingerprint"]["salt"] = "x"
    add("fingerprint-member-unknown", "the leaf's fingerprint carries a member the OCSF object lacks", REFUSED,
        _edit(extra_member))

    def scope_types(nodes):
        nodes["leaf"]["scopes"] = ["refunds:create", 7]
    add("scopes-not-strings", "the leaf's scopes hold a number", REFUSED, _edit(scope_types))

    def time_type(nodes):
        nodes["leaf"]["expiration_time"] = "1795000420000"
    add("expiration-time-not-an-integer", "the leaf's expiration_time is a string", REFUSED, _edit(time_type))

    add("export-not-an-array", "the export is one event object, not an array", REFUSED, export(chain())[-1])
    return out


def identity_subset() -> dict[str, Any]:
    raw = IDENTITY_SOURCE.read_bytes()
    keep = [case for case in json.loads(raw)
            if (case["function"] == "act_chain_digest" and "digest" in case["expected"])
            or case["expected"].get("refused") == "identity_out_of_domain"]
    return {"about": "The identity_digests vectors whose value the hop fingerprint must reproduce: every "
                     "act_chain_digest digest (the act claim hashed as it is) and every identity_out_of_domain "
                     "refusal with its reason. Copied by scripts/gen-delegation-chain-vectors.py.",
            "source": "packages/probity-records/vectors/shared/identity_digests.json",
            "source_sha256": hashlib.sha256(raw).hexdigest(), "cases": keep}


def build(identity: bool = True) -> dict[Path, bytes]:
    files: dict[Path, bytes] = {}
    members = []
    for name, description, expected, events, assessment in cases():
        raw = encoded(events)
        case = {"schema_version": "probity-case/v1", "case_id": name,
                "artifacts": {"events": {"path": "events.json", "length": len(raw),
                                         "sha256": hashlib.sha256(raw).hexdigest()}}}
        policy = {"schema_version": "probity-policy/v1", "assessments": {name: assessment}}
        entry = {"id": name, "description": description, "expected": expected, "files": []}
        for role, data in (("case.json", encoded(case)), ("policy.json", encoded(policy)), ("events.json", raw)):
            files[DATA / "cases" / name / role] = data
            entry["files"].append({"path": f"cases/{name}/{role}", "bytes": len(data),
                                   "sha256": hashlib.sha256(data).hexdigest()})
        members.append(entry)
        if name == "bound-chain":
            for role in ("case.json", "policy.json", "events.json"):
                files[EXAMPLE / role] = files[DATA / "cases" / name / role]
    files[DATA / "MANIFEST.json"] = encoded({
        "schema": "probity.delegation-chain-binding-vectors/v1", "claim_type": CLAIM_TYPE,
        "about": "Authored synthetic OCSF event exports. Expectations are written by hand in "
                 "scripts/gen-delegation-chain-vectors.py, never read from the verifier.",
        "members": members})
    if identity:
        files[DATA / "identity-digests.json"] = encoded(identity_subset())
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    written = build()
    if args.check:
        stale = [path for path, data in written.items() if not path.is_file() or path.read_bytes() != data]
        listed = {path for path in (DATA / "cases").rglob("*") if path.is_file()}
        extra = sorted(listed - set(written))
        for path in [*stale, *extra]:
            print(f"differs: {path.relative_to(ROOT)}")
        if stale or extra:
            print("regenerate: uv run --directory packages/agent-evidence-verify python "
                  "scripts/gen-delegation-chain-vectors.py")
            return 1
        print(f"delegation-chain vectors current: {len(written)} files")
        return 0
    for path in sorted({path for path in (DATA / "cases").rglob("*") if path.is_file()} - set(written)):
        path.unlink()
    for directory in sorted((DATA / "cases").glob("*/"), reverse=True):
        if not any(directory.iterdir()):
            directory.rmdir()
    for path, data in written.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(f"wrote {len(written)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
