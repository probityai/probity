"""The generated inputs the audit-record properties are judged over, and the readings 0.10.0 gave.

The domain: conforming and refused members of the vendored corpora, every node of each (of each
record, for a set) replaced by each value of ``audit_record_hostile.HOSTILE`` (the long URLs left
out) or by either revision token, or removed, and signed under the hostile module's key. Every
variant at a node a text-dependent or changed rule reads (``FOCUS``) is kept; of the rest, every
``STRIDE``-th, so the suite stays bounded while every node of every member is still reached by
some value. The whole cross product is a job of its own; this is the part the suite carries.

``python tests/audit_record_domain.py <src of 0.10.0> <out.json> [workers]`` judges the domain
with agent-evidence-verify 0.10.0 (commit 16335c85, its ``src`` directory exported with
``git archive``) and writes ``data/audit-record-baseline/0.10.0.json``. It is the generator of that
file: rerun it whenever the domain changes, and the digest in the file says when it must.
"""

from __future__ import annotations

import collections
import datetime
import hashlib
import json
import math
import multiprocessing
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_record_hostile import (
    HOSTILE,
    LONG_URLS,
    PUBLIC,
    envelope_bytes,
    signed,
    statement_of,
)
from audit_record_hostile import variants as _variants

DATA = Path(__file__).parent / "data"
BASELINE = DATA / "audit-record-baseline" / "0.10.0.json"

#: The two revision tokens, as values a presenter can write anywhere in a record.
REVISION_TOKENS = ["draft-gilda-audit-agent-audit-record-04",
                   "draft-gilda-audit-agent-audit-record-05-proposed"]
VALUES: list[Any] = [h for h in HOSTILE if h not in LONG_URLS] + REVISION_TOKENS

#: (corpus directory, draftId). PR1, PR5 and PR2 carry a principal (conforming, expired, and the
#: principal corpus's own); FR1 and FR2 an input under and exactly at maxAge; CS1 a consumption,
#: A1 an anchor; CS53 a set released before a deadline and CS54 one at it.
MEMBERS = (
    ("audit-record", "PR1"), ("audit-record", "PR5"), ("audit-principal", "PR2"),
    ("audit-record", "FR1"), ("audit-record-proposed", "FR2"), ("audit-record", "CS1"),
    ("audit-record", "A1"), ("audit-record", "CS53"), ("audit-record-proposed", "CS54"),
)

PRINCIPAL_TIME_PATHS = (("predicate", "decision", "reportedAt"),
                        ("predicate", "principal", "issuedAt"),
                        ("predicate", "principal", "expiresAt"))
ISSUER = ("predicate", "principal", "issuer")


def _principal_node(path: tuple) -> bool:
    return path[:2] == ("predicate", "principal") or path in PRINCIPAL_TIME_PATHS


def _principal_time_or_issuer(path: tuple) -> bool:
    return path in PRINCIPAL_TIME_PATHS or path == ISSUER


def _freshness_node(path: tuple) -> bool:
    return path == PRINCIPAL_TIME_PATHS[0] or (
        path[:3] == ("predicate", "evaluation", "inputs") and path[-1:] in (("lastResult",),
                                                                            ("maxAge",)))


def _deadline_node(path: tuple) -> bool:
    return path == PRINCIPAL_TIME_PATHS[0] or path[-1:] == ("deadline",)


#: Per member, the nodes a rule that reads the text, or a rule 0.11.0 changed, reads: every
#: value is written there. PR1 carries the whole principal; the other principal members its
#: times and issuer; the freshness members the input ages; the sets the dates and the deadline.
FOCUS = {
    "PR1": _principal_node, "PR5": _principal_time_or_issuer, "PR2": _principal_time_or_issuer,
    "FR1": _freshness_node, "FR2": _freshness_node, "CS53": _deadline_node,
    "CS54": _deadline_node,
}
#: Prime to both run lengths (a node gets every value, and then is removed; the root is only
#: replaced), so the kept values rotate across the nodes.
STRIDE = 37
assert math.gcd(STRIDE, len(VALUES)) == 1 and math.gcd(STRIDE, len(VALUES) + 1) == 1


@dataclass(frozen=True)
class Item:
    """One input: the member, the shape the consumer names, the node replaced (for a set, the
    record's index first), the value written there (``None`` with ``removed``), the bytes, the
    statements the bytes sign, and the index of the varied statement among them."""

    member: str
    shape: str
    path: tuple
    value: Any
    removed: bool
    raw: bytes
    statements: tuple
    varied: int

    @property
    def node(self) -> tuple:
        """The replaced node inside its statement."""
        return self.path[1:] if self.shape == "set" else self.path

    @property
    def envelope(self) -> bytes:
        """The varied record alone, as the principal claim is handed it."""
        return self.raw if self.shape == "envelope" else envelope_bytes(
            self.statements[self.varied])


def manifest(root: str) -> dict[str, Any]:
    return json.loads((DATA / root / "MANIFEST.json").read_text(encoding="utf-8"))


def trust(root: str) -> dict[str, Any]:
    """The corpus trust document with the observer key the variants are signed under."""
    document = manifest(root)
    document["keys"]["observer"]["publicKey"] = PUBLIC
    return document


def entry(root: str, draft_id: str) -> dict[str, Any]:
    return next(e for e in manifest(root)["vectors"] if e["draftId"] == draft_id)


def _replacements(value: Any) -> Iterator[tuple[tuple, Any, bool, Any]]:
    """``variants`` of ``value``, each with the value written at its node, or removed. The
    hostile module writes every value of ``VALUES`` at a node, then removes it (the root is
    only replaced), one node after another, so the position in a node's run names the value."""
    previous, position = None, 0
    for path, statement in _variants(value, VALUES):
        position = position + 1 if path == previous else 0
        previous = path
        removed = bool(path) and position == len(VALUES)
        yield path, None if removed else VALUES[position], removed, statement


def _kept(member: str, path: tuple, index: int) -> bool:
    focus = FOCUS.get(member)
    return (focus is not None and focus(path)) or index % STRIDE == 0


def items(root: str, draft_id: str) -> Iterator[Item]:
    """The member's part of the domain, in a fixed order."""
    record = json.loads((DATA / root / entry(root, draft_id)["file"]).read_text(encoding="utf-8"))
    if "records" not in record:
        for index, (path, value, removed, statement) in enumerate(
                _replacements(statement_of(record))):
            if _kept(draft_id, path, index):
                yield Item(draft_id, "envelope", path, value, removed,
                           envelope_bytes(statement), (statement,), 0)
        return
    statements = [statement_of(envelope) for envelope in record["records"]]
    originals = [signed(statement) for statement in statements]
    index = 0
    for at, original in enumerate(statements):
        for path, value, removed, statement in _replacements(original):
            if _kept(draft_id, path, index):
                records = list(originals)
                records[at] = signed(statement)
                held = (*statements[:at], statement, *statements[at + 1:])
                yield Item(draft_id, "set", (at, *path), value, removed,
                           json.dumps({**record, "records": records}).encode(), held, at)
            index += 1


def digest(member_items: list[Item]) -> str:
    """What the baseline was judged over, so a changed domain cannot read a stale baseline."""
    hasher = hashlib.sha256()
    for item in member_items:
        hasher.update(item.shape.encode() + b"\0" + item.raw + b"\0" + item.envelope + b"\0")
    return hasher.hexdigest()


def normal_full(check: dict[str, Any]) -> dict[str, Any]:
    """The parts of a full-claim check 0.10.0 and 0.11.0 both report: the verdict, codes,
    derived tier and limit of a record, and the verdict, codes and listed gaps of a set."""
    def record(part: dict[str, Any]) -> dict[str, Any]:
        return {k: part[k] for k in ("verdict", "codes", "derivedTier", "withinLimit") if k in part}

    out = record(check)
    if "set" in check:
        out["set"] = {k: check["set"][k] for k in ("verdict", "codes", "missing")}
        out["records"] = [record(r) for r in check.get("records", [])]
    return out


def normal_alone(check: dict[str, Any]) -> dict[str, Any]:
    return {k: check[k] for k in ("verdict", "codes")}


def fingerprint(claim: str, check: dict[str, Any] | None) -> str:
    """A short digest of what both versions report in one claim's check."""
    body = None if check is None else (normal_full if claim == "full" else normal_alone)(check)
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:10]


def old_principal_reading(value: Any) -> datetime.datetime | None:
    """The instant 0.10.0's principal claim read from a time: ``fromisoformat``, any offset."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


# --------------------------------------------------------------------------
# The generator of data/audit-record-baseline/0.10.0.json.
# --------------------------------------------------------------------------

_CHILD = r'''
import hashlib, json, resource, signal, sys, tempfile
from pathlib import Path
resource.setrlimit(resource.RLIMIT_AS, (6 * 2**30, 6 * 2**30))
sys.path[:0] = [sys.argv[1]]
from agent_evidence_verify import adjudicate
from agent_evidence_verify.adapters import audit_principal, audit_record

class Hang(Exception):
    pass

def alarm(*_):
    raise Hang()

signal.signal(signal.SIGALRM, alarm)
job = json.loads(sys.stdin.read())

def bind(tmp, name, data):
    (tmp / name).write_bytes(data)
    return {"path": name, "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}

def run(assessment, artifacts):
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        bound = {name: bind(tmp, name, data) for name, data in artifacts.items()}
        signal.alarm(60)
        try:
            out = adjudicate({"schema_version": "probity-case/v1", "case_id": "c",
                              "artifacts": bound},
                             {"schema_version": "probity-policy/v1",
                              "assessments": {"c": assessment}}, tmp)
        except BaseException as e:
            return ["RAISE:" + type(e).__name__, None]
        finally:
            signal.alarm(0)
        return [out["reason"], out["checks"][0] if out.get("checks") else None]

trust = job["trust"].encode()
result = []
for raw, envelope, shape in job["items"]:
    full = {"claim_type": audit_record.CLAIM_TYPE, "record": "r.json", "trust": "t.json",
            "shape": shape}
    if job["predicate_type"]:
        full["predicate_type"] = job["predicate_type"]
    alone = {"claim_type": audit_principal.CLAIM_TYPE, "envelope": "e.json",
             "observer_public_key": job["public"]}
    result.append([run(full, {"r.json": raw.encode("latin-1"), "t.json": trust}),
                   run(alone, {"e.json": envelope.encode("latin-1")})])
print(json.dumps(result))
'''


def _judge_old(job: tuple[str, dict[str, Any]]) -> list:
    old_src, payload = job
    proc = subprocess.run([sys.executable, "-I", "-c", _CHILD, old_src], input=json.dumps(payload),
                          capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise SystemExit("0.10.0 child failed: " + proc.stderr[-3000:])
    return json.loads(proc.stdout)


def generate(old_src: str, out: Path, workers: int) -> None:
    table: dict[str, Any] = {
        "generator": "tests/audit_record_domain.py",
        "verifier": "agent-evidence-verify 0.10.0 (probityai/probity 16335c85)",
        "python": sys.version.split()[0], "members": {}}
    reasons: dict[str, int] = {}
    for root, draft_id in MEMBERS:
        member_items = list(items(root, draft_id))
        jobs = []
        for start in range(0, len(member_items), 200):
            chunk = member_items[start:start + 200]
            jobs.append((old_src, {
                "trust": json.dumps(trust(root)), "public": PUBLIC,
                "predicate_type": entry(root, draft_id).get("predicateType"),
                "items": [[i.raw.decode("latin-1"), i.envelope.decode("latin-1"), i.shape]
                          for i in chunk]}))
        with multiprocessing.Pool(workers) as pool:
            judged = [r for part in pool.map(_judge_old, jobs) for r in part]
        rows = []
        for (full_reason, full_check), (alone_reason, alone_check) in judged:
            codes = [reasons.setdefault(r, len(reasons)) for r in (full_reason, alone_reason)]
            rows.append([*codes, fingerprint("full", full_check),
                         fingerprint("alone", alone_check)])
        table["members"][draft_id] = {"digest": digest(member_items), "rows": rows}
        counts = collections.Counter(r for r, _ in (j[0] for j in judged))
        print(draft_id, len(rows), "raised", sum(v for k, v in counts.items() if k.startswith(
            "RAISE")), flush=True)
    table["reasons"] = sorted(reasons, key=reasons.__getitem__)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(table, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    generate(sys.argv[1], Path(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 4)
