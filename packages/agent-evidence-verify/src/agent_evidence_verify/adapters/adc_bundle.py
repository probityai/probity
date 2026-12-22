"""Read one Agentic-Datacenter evidence bundle and say whether its records hold together.

The command ``agent-evidence-verify adc-verify`` reads an ``adc-verify-request/1`` object on standard
input, names a read-only directory that holds one bundle, and prints one of three verdicts:

``consistent``    every check this reader makes found the records in agreement, and everything it did not
                  check is listed in ``not_checked``;
``inconsistent``  the bundle itself shows a disagreement (a file that is not what the manifest lists, a
                  receipt that contradicts its decision, a write under no decision, ...);
``cannot_tell``   evidence a verdict needs is missing, or the bundle is outside the shapes this reader
                  accepts. Its absence proves nothing either way, so it is never ``consistent``.

This is an independent implementation, written from the public description of the evidence model; nothing of
the owner's verifier is imported or copied (docs/adc-bundle.md, "Provenance"). The records are the simulator's own,
unsigned records of a simulated plant: records that agree are not proof that anything was carried out,
and a step removed from every record with its ids, sequence numbers, counts and the manifest all
renumbered to match shows nothing in the bundle (a declared limit, never claimed as detected).

The order of judgement is fixed. Names and file kinds, the manifest, and the digest of every file come
first; a bundle that is not what its manifest lists is ``inconsistent`` whatever else is true of it. Then
every record file is read strictly (UTF-8, one I-JSON object per line, no repeated member, no NaN or
Infinity, no lone surrogate, every word of the closed vocabulary known); a record two readers could read
two ways decides nothing, so the bundle is outside and the verdict is ``cannot_tell``. Only then are the
records compared with one another.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..ijson import IJSONError, describe, parse_ijson
from .jcs_canonical import Refusal, serialize

REQUEST_SCHEMA = "adc-verify-request/1"
CONSISTENT = "consistent"
INCONSISTENT = "inconsistent"
CANNOT_TELL = "cannot_tell"
VERDICTS = (CONSISTENT, INCONSISTENT, CANNOT_TELL)

#: The native outcome words of this reader. Only the first is a statement about the accepted set.
OUTSIDE = "BUNDLE_OUTSIDE_ACCEPTED_SET"
INCOMPLETE = "EVIDENCE_INCOMPLETE"
HOLDS = "RECORDS_AGREE"
BROKEN = "RECORDS_DISAGREE"

MAX_REQUEST_BYTES = 64 * 1024
MAX_FILE_BYTES = 128 * 1024 * 1024
MAX_ROWS = 2_000_000
#: The whole bundle: its files are read one after another, and only the ones the reader parses are kept.
MAX_BUNDLE_BYTES = 512 * 1024 * 1024
MAX_FILES = 256
#: A finding quotes the records, so its text is cut here: the answer stays small whatever the bundle holds.
MAX_DETAIL = 400

# ---- the closed vocabulary (C2) -------------------------------------------------------------------------------------
# Every word below is one the public evidence-model text, its three decision records on records another system
# can link, a verification track and an undo that counts only when read back, or the invariants page names.
GATE_VERDICTS = frozenset({"ALLOW", "DENY", "VERIFY", "ABSTAIN"})
OUTCOME_WORDS = frozenset({"APPLIED", "NOT_EXECUTED", "REJECTED", "ROLLED_BACK", "PARTIALLY_APPLIED", "UNKNOWN"})
#: Outcomes that carried a write out in whole or in part (the public text's EXECUTED_OUTCOMES).
EXECUTED_OUTCOMES = frozenset({"APPLIED", "ROLLED_BACK", "PARTIALLY_APPLIED"})
#: Outcomes of a step whose writes were undone, in whole or in part. So is REJECTED after an accepted write.
UNDONE_OUTCOMES = frozenset({"ROLLED_BACK", "PARTIALLY_APPLIED"})
RECEIPT_SCHEMAS = frozenset({"adc-outcome-receipt/1", "adc-outcome-receipt/2"})
BINDING_PROFILE = "adc-action-binding/1"
TRACE_STEPS = frozenset({"proposal", "decision", "command", "outcome"})
TRACE_STATUSES = OUTCOME_WORDS

#: Checks C3, C4 and C5 count toward the verdict only while a census of as-made bundles finds zero
#: disagreement for them. A check the census demoted is listed in the spec's revision, and here.
VERDICT_BEARING: frozenset[str] = frozenset({"C3", "C4", "C5"})

APPROVAL_WINDOW_MS = 30_000

# Every pattern is used with fullmatch: ``$`` also matches before a final newline, so ``match`` with ``$`` would
# take "decisions.jsonl\n" for a plain name. Digits are ASCII only, and a number has at most 15 of them, so every
# number this reader converts is exact and no conversion meets the interpreter's limit on long digit strings.
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_BINDING = re.compile(r"sha256:[0-9a-f]{64}")
_PROPOSAL_ID = re.compile(r"prop-([0-9]{5,15})")
_WRITE_INDEX = re.compile(r"0|[1-9][0-9]{0,14}")

RECORD_FILES = ("decisions.jsonl", "change_log.jsonl", "outcomes.jsonl", "action_trace.jsonl",
                "escalations.jsonl", "state_hashes.jsonl")
REQUIRED_RECORD_FILES = ("decisions.jsonl", "change_log.jsonl", "action_trace.jsonl", "escalations.jsonl",
                         "state_hashes.jsonl", "metrics.json")
GATE_EVIDENCE = "gate_evidence.json"
TEXT_FILES = ("action_trace.md",)
PARSED_FILES = frozenset({*RECORD_FILES, "metrics.json", GATE_EVIDENCE})
KNOWN_FILES = frozenset({"manifest.json", *PARSED_FILES, *TEXT_FILES})


class Outside(Exception):
    """The bundle is not in the accepted set. ``shape`` names what put it there."""

    def __init__(self, shape: str, detail: str) -> None:
        super().__init__(f"{shape}: {detail}")
        self.shape = shape
        self.detail = detail


class Absent(Exception):
    """A record file the verdict needs is in neither the bundle nor the manifest: evidence is missing."""


@dataclass(frozen=True)
class Finding:
    kind: str  # INCONSISTENT or CANNOT_TELL
    check: str
    detail: str


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    gate_findings: dict[str, int] = field(default_factory=dict)
    demoted: list[Finding] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    coverage: dict[str, int] = field(default_factory=dict)

    def disagree(self, check: str, detail: str) -> None:
        self._add(Finding(INCONSISTENT, check, _cut(detail)))

    def missing(self, check: str, detail: str) -> None:
        self._add(Finding(CANNOT_TELL, check, _cut(detail)))

    def _add(self, finding: Finding) -> None:
        if finding.check in {"C3", "C4", "C5"} and finding.check not in VERDICT_BEARING:
            self.demoted.append(finding)
        else:
            self.findings.append(finding)

    def not_made(self, what: str) -> None:
        if what not in self.not_checked:
            self.not_checked.append(what)


def _cut(detail: str) -> str:
    return detail if len(detail) <= MAX_DETAIL else f"{detail[:MAX_DETAIL]}... ({len(detail)} characters)"


# ---- small strict helpers -------------------------------------------------------------------------------------------


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def same(left: object, right: object) -> bool:
    """JSON equality where ``true`` is not ``1`` and ``1`` equals ``1.0`` (a number is a number)."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if _is_number(left) and _is_number(right):
        return bool(left == right)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(same(a, b) for a, b in zip(left, right, strict=True))
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(same(left[k], right[k]) for k in left)
    return type(left) is type(right) and left == right


def _field(row: Mapping[str, Any], name: str, kinds: tuple[str, ...], where: str) -> Any:
    """``row[name]`` when it has one of the named kinds, else the bundle is outside (a shape this reader refuses)."""
    if name not in row:
        raise Outside(f"{where}-field-missing", f"{where} has no member {name!r}")
    value = row[name]
    for kind in kinds:
        if _kind_ok(value, kind):
            return value
    raise Outside(f"{where}-field-type", f"{where} member {name!r} is not {'/'.join(kinds)}")


def _kind_ok(value: object, kind: str) -> bool:
    match kind:
        case "str":
            return isinstance(value, str)
        case "int":
            return _is_int(value) and int(value) >= 0  # type: ignore[call-overload]
        case "bool":
            return isinstance(value, bool)
        case "null":
            return value is None
        case "list":
            return isinstance(value, list)
        case "dict":
            return isinstance(value, dict)
        case "number":
            return _is_number(value)
        case "any":
            return True
    raise AssertionError(kind)


def _word(row: Mapping[str, Any], name: str, vocabulary: frozenset[str], where: str) -> str:
    value = _field(row, name, ("str",), where)
    if value not in vocabulary:
        raise Outside("vocabulary", f"{where} member {name!r} is {value!r}, a word the evidence model does not name")
    return str(value)


def _scalar(value: object) -> bool:
    return value is None or isinstance(value, (bool, str)) or _is_number(value)


# ---- reading the bundle (S0, S1, C1, C6) ----------------------------------------------------------------------------


@dataclass
class Bundle:
    root: Path
    manifest: dict[str, Any]
    raw: dict[str, bytes]
    unlisted: list[str]
    changed: list[str]
    missing_listed: list[str]


def _read_exact(path: Path) -> bytes:
    """A regular file's bytes, read without following a link and refusing one past the size cap."""
    # O_NONBLOCK: a pipe put in the file's place after the directory was listed is refused below, never waited on.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise Outside("not-a-regular-file", f"{path.name} is not a regular file")
        if info.st_size > MAX_FILE_BYTES:
            raise Outside("file-too-large", f"{path.name} is larger than {MAX_FILE_BYTES} bytes")
        chunks: list[bytes] = []
        remaining = MAX_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(1 << 20, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_FILE_BYTES:
            raise Outside("file-too-large", f"{path.name} is larger than {MAX_FILE_BYTES} bytes")
        return data
    finally:
        os.close(fd)


def _parse(data: bytes, what: str) -> Any:
    try:
        return parse_ijson(data)
    except IJSONError as exc:
        raise Outside("not-strict-json", f"{what}: {describe(exc)}") from exc


def _parse_lines(data: bytes, what: str) -> list[dict[str, Any]]:
    """One strict I-JSON object per line, split on LF alone: no blank line, no CR, no padding, nothing else."""
    if not data:
        return []
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise Outside("not-utf8", f"{what}: invalid UTF-8 at byte {exc.start}") from exc
    if text.startswith("﻿"):
        raise Outside("not-utf8", f"{what}: a byte-order mark precedes the text")
    pieces = text.split("\n")
    if pieces[-1] == "":
        pieces.pop()
    if len(pieces) > MAX_ROWS:
        raise Outside("file-too-large", f"{what} has more than {MAX_ROWS} lines")
    rows: list[dict[str, Any]] = []
    for number, line in enumerate(pieces, start=1):
        if line == "":
            raise Outside("blank-line", f"{what} line {number} is blank")
        # A carriage return anywhere in a line, not only at its end: JSON reads one between two tokens as
        # whitespace, and a reader that splits lines on CR as well as LF reads the same bytes as two lines.
        if "\r" in line or line != line.strip(" \t"):
            raise Outside("line-padding", f"{what} line {number} has a carriage return or surrounding whitespace")
        try:
            value = parse_ijson(line)
        except IJSONError as exc:
            raise Outside("not-strict-json", f"{what} line {number}: {describe(exc)}") from exc
        if not isinstance(value, dict):
            raise Outside("not-an-object", f"{what} line {number} is not a JSON object")
        rows.append(value)
    return rows


def _scan_directory(root: Path) -> list[str]:
    """The names in the bundle directory; every one a plain name of a regular file, or the bundle is outside."""
    try:
        info = os.stat(root, follow_symlinks=False)
    except OSError as exc:
        raise Outside("bundle-unreadable", f"the bundle path cannot be read ({exc.strerror or 'error'})") from exc
    except ValueError as exc:  # a NUL, or a character the file system's encoding does not have
        raise Outside("bundle-unreadable", "the bundle path is not one the system can name") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise Outside("bundle-not-a-directory", "the bundle path is not a directory")
    names: list[str] = []
    try:
        for entry in root.iterdir():
            if not _NAME.fullmatch(entry.name) or entry.name.endswith("."):
                raise Outside("file-name", f"a name in the bundle is not a plain file name: {entry.name!r}")
            if not stat.S_ISREG(os.stat(entry, follow_symlinks=False).st_mode):
                raise Outside("not-a-regular-file", f"{entry.name!r} is a link, a directory or another kind of entry")
            names.append(entry.name)
            if len(names) > MAX_FILES:
                raise Outside("bundle-too-large", f"the bundle holds more than {MAX_FILES} files")
    except OSError as exc:
        raise Outside("bundle-unreadable", f"the bundle directory cannot be listed ({exc.strerror or 'error'})") from exc
    return sorted(names)


def open_bundle(root: Path) -> Bundle:
    names = _scan_directory(root)
    if "manifest.json" not in names:
        raise Outside("manifest-missing", "the bundle has no manifest.json")
    manifest_bytes = _read_exact(root / "manifest.json")
    total = len(manifest_bytes)
    manifest = _parse(manifest_bytes, "manifest.json")
    if not isinstance(manifest, dict):
        raise Outside("manifest-shape", "manifest.json is not a JSON object")
    version = manifest.get("schema_version")
    if not _is_int(version) or version != 1:
        raise Outside("schema-version", f"manifest schema_version is {version!r}; this reader reads schema 1")
    files = manifest.get("files")
    if not isinstance(files, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in files.items()):
        raise Outside("manifest-shape", "manifest files is not an object of file names to digests")
    for name, digest in files.items():
        if not _NAME.fullmatch(name) or name.endswith(".") or name == "manifest.json":
            raise Outside("file-name", f"the manifest lists {name!r}, which is not a plain file name of the bundle")
        if not _HEX64.fullmatch(digest):
            raise Outside("manifest-shape", f"the manifest digest of {name!r} is not 64 lowercase hex digits")
    raw: dict[str, bytes] = {}
    changed: list[str] = []
    missing_listed: list[str] = []
    for name in names:
        if name == "manifest.json":
            continue
        data = _read_exact(root / name)
        total += len(data)
        if total > MAX_BUNDLE_BYTES:
            raise Outside("bundle-too-large", f"the bundle is larger than {MAX_BUNDLE_BYTES} bytes")
        raw[name] = data if name in PARSED_FILES else b""  # the digest is all that is read of any other file
        if name in files and hashlib.sha256(data).hexdigest() != files[name]:
            changed.append(name)
    for name in sorted(files):
        if name not in raw:
            missing_listed.append(name)
    unlisted = [n for n in names if n != "manifest.json" and n not in files]
    return Bundle(root, manifest, raw, unlisted, changed, missing_listed)


# ---- the parsed records ---------------------------------------------------------------------------------------------


@dataclass
class Records:
    decisions: list[dict[str, Any]]
    change_log: list[dict[str, Any]]
    receipts: list[dict[str, Any]] | None
    trace: list[dict[str, Any]]
    escalations: list[dict[str, Any]]
    metrics: dict[str, Any]
    has_bindings: bool
    #: The decision_ref of each step that was undone: see ``_undone_steps``.
    undone: frozenset[str] = frozenset()


def _validate_decision(row: dict[str, Any]) -> None:
    where = "decision"
    _field(row, "proposal_id", ("str",), where)
    # ``#`` and ``+`` join a decision_ref to a write in the change log, so a reference that holds one reads two ways.
    if re.search(r"[#+]", _field(row, "decision_ref", ("str",), where)):
        raise Outside("decision-ref", f"the decision_ref {row['decision_ref'][:120]!r} holds a '#' or '+'")
    _field(row, "contract_id", ("str",), where)
    _field(row, "arguments", ("dict",), where)
    _word(row, "verdict", GATE_VERDICTS, where)
    _word(row, "outcome", OUTCOME_WORDS, where)
    _field(row, "time_ms", ("int",), where)
    _field(row, "expires_at_ms", ("int", "null"), where)
    for name in ("limit_errors", "contract_errors", "premises", "approvers", "writes"):
        _field(row, name, ("list",), where)
    if "required_approvers" in row:
        _field(row, "required_approvers", ("int",), where)
    if not all(isinstance(name, str) and name for name in row["approvers"]):
        raise Outside("decision-field-type", "an entry of the decision's approvers is not a name")
    for premise in row["premises"]:
        if not isinstance(premise, dict) or "holds" not in premise or not (
            premise["holds"] is None or isinstance(premise["holds"], bool)
        ):
            raise Outside("decision-field-type", "a premise has no holds of true, false or null")
    _validate_writes(row["writes"], "writes")
    if "action_binding" in row and not isinstance(row["action_binding"], str):
        raise Outside("decision-field-type", "action_binding is not a string")
    if "approved_writes" in row:
        _validate_writes(_field(row, "approved_writes", ("list",), where), "approved_writes")


def _validate_writes(writes: list[Any], name: str) -> None:
    """The writes a decision authorized, directly or at approval: each ``[tag, value, ...]``, a string and a scalar."""
    for write in writes:
        if not isinstance(write, list) or len(write) < 2 or not isinstance(write[0], str) or not _scalar(write[1]):
            raise Outside("decision-field-type", f"an entry of the decision's {name} is not [tag, value, ...]")


def _validate_change(row: dict[str, Any]) -> None:
    where = "change-log row"
    _field(row, "seq", ("int",), where)
    _field(row, "tag", ("str",), where)
    _field(row, "accepted", ("bool",), where)
    _field(row, "code", ("str",), where)
    _field(row, "time_ms", ("int",), where)
    _field(row, "decision_ref", ("str", "null"), where)
    for name in ("old", "new"):
        if name not in row or not _scalar(row[name]):
            raise Outside("change-log row-field-type", f"change-log row member {name!r} is missing or not a scalar")
    if "requested" in row and not _scalar(row["requested"]):
        raise Outside("change-log row-field-type", "requested is not a scalar")
    if "write_index" in row and not _kind_ok(row["write_index"], "int"):
        raise Outside("change-log row-field-type", "write_index is not a non-negative integer")
    if "action_binding" in row and not isinstance(row["action_binding"], str):
        raise Outside("change-log row-field-type", "action_binding is not a string")


def _validate_receipt(row: dict[str, Any]) -> None:
    where = "receipt"
    _word(row, "schema", RECEIPT_SCHEMAS, where)
    _field(row, "decision_ref", ("str",), where)
    _field(row, "proposal_id", ("str",), where)
    _field(row, "action_binding", ("str",), where)
    _word(row, "outcome", OUTCOME_WORDS, where)
    _field(row, "time_ms", ("int",), where)
    writes = _field(row, "writes", ("list",), where)
    for write in writes:
        if not isinstance(write, dict):
            raise Outside("receipt-field-type", "a receipt write is not an object")
        _field(write, "index", ("int",), "receipt write")
        _field(write, "tag", ("str",), "receipt write")
        _field(write, "accepted", ("bool",), "receipt write")
        _field(write, "code", ("str",), "receipt write")
        for name in ("requested", "read_back"):
            if name not in write or not _scalar(write[name]):
                raise Outside("receipt-field-type", f"a receipt write has no scalar {name!r}")
    if row["schema"] == "adc-outcome-receipt/2" and not isinstance(row.get("not_restored"), list):
        raise Outside("receipt-field-type", "a receipt of schema /2 names no not_restored list")


def _validate_trace(row: dict[str, Any]) -> None:
    where = "trace row"
    _field(row, "proposal_id", ("str",), where)
    _field(row, "contract", ("str",), where)
    links = _field(row, "links", ("list",), where)
    for link in links:
        if not isinstance(link, dict):
            raise Outside("trace row-field-type", "a trace link is not an object")
        step = _word(link, "step", TRACE_STEPS, "trace link")
        if step == "proposal":
            _field(link, "arguments", ("dict",), "trace link")
            _field(link, "contract", ("str",), "trace link")
        elif step == "decision":
            _field(link, "decision_ref", ("str",), "trace link")
            _word(link, "verdict", GATE_VERDICTS, "trace link")
        elif step == "command":
            _field(link, "tag", ("str",), "trace link")
            _field(link, "accepted", ("bool",), "trace link")
            _field(link, "code", ("str",), "trace link")
            for name in ("old", "new"):
                if name not in link:
                    raise Outside("trace link-field-missing", f"trace link has no member {name!r}")
                if not _scalar(link[name]):
                    raise Outside("trace link-field-type", f"trace link member {name!r} is not a scalar")
        else:
            _word(link, "status", TRACE_STATUSES, "trace link")


def _validate_metrics(metrics: dict[str, Any]) -> None:
    inner = metrics.get("metrics")
    if not isinstance(inner, dict):
        raise Outside("metrics-shape", "metrics.json has no metrics object")
    for name, value in inner.items():
        if not isinstance(name, str):
            raise Outside("metrics-shape", "a metric name is not a string")
        if isinstance(value, bool) and name in COUNTERS:
            raise Outside("metrics-field-type", f"counter {name!r} is a boolean")
    for name in COUNTERS:
        if name in inner and not _kind_ok(inner[name], "int"):
            raise Outside("metrics-field-type", f"counter {name!r} is not a non-negative integer")


def _validate_records_block(block: object) -> None:
    """The manifest's ``records``: the formats the records follow, each a word, and ``signed: false``.

    Each member is type-checked before its word is looked up, so valid JSON of another kind (a list where a word
    belongs) is a shape this reader refuses, never an exception. ``signed: true`` is outside because this reader
    checks no signature. ``counts`` is outside because the public text says steps and receipts are counted against
    it when given but does not give its shape, and a stated count this reader cannot read must not be skipped.
    """
    if not isinstance(block, dict):
        raise Outside("manifest-shape", "manifest records is not an object")
    for name, vocabulary in (("action_binding", frozenset({BINDING_PROFILE})), ("outcome_receipt", RECEIPT_SCHEMAS)):
        value = block.get(name)
        if value is None:
            continue
        if not isinstance(value, str):
            raise Outside("manifest-shape", f"manifest records member {name!r} is not a string")
        if value not in vocabulary:
            raise Outside("vocabulary", f"manifest records member {name!r} names {value!r}")
    if "signed" in block:
        if not isinstance(block["signed"], bool):
            raise Outside("manifest-shape", "manifest records member 'signed' is not true or false")
        if block["signed"]:
            raise Outside("records-signed", "the manifest says the records are signed, and this reader checks no signature")
    if "counts" in block:
        raise Outside("records-counts", "the manifest states records.counts, whose shape the public text does not give")


COUNTERS = ("proposals", "executed_over_limit", "executed_on_stale_premises", "escalations", "rolled_back",
            "verdict_allow", "verdict_deny", "verdict_verify", "verdict_abstain", "operator_writes",
            "operator_writes_refused")


def read_records(bundle: Bundle, report: Report) -> Records:
    raw = bundle.raw
    manifest = bundle.manifest
    absent = [name for name in REQUIRED_RECORD_FILES if name not in raw]
    if absent:
        raise Absent(f"{', '.join(absent)} is not in the bundle and the manifest does not list it")
    parsed: dict[str, list[dict[str, Any]]] = {}
    for name in RECORD_FILES:
        if name in raw:
            parsed[name] = _parse_lines(raw[name], name)
    metrics_obj: dict[str, Any] = {}
    if "metrics.json" in raw:
        loaded = _parse(raw["metrics.json"], "metrics.json")
        if not isinstance(loaded, dict):
            raise Outside("metrics-shape", "metrics.json is not a JSON object")
        _validate_metrics(loaded)
        metrics_obj = loaded
    if GATE_EVIDENCE in raw and not isinstance(_parse(raw[GATE_EVIDENCE], GATE_EVIDENCE), dict):
        raise Outside("gate-evidence-shape", "gate_evidence.json is not a JSON object")
    records_block = manifest.get("records")
    if records_block is not None:
        _validate_records_block(records_block)
    decisions = parsed.get("decisions.jsonl", [])
    change_log = parsed.get("change_log.jsonl", [])
    trace = parsed.get("action_trace.jsonl", [])
    for row in decisions:
        _validate_decision(row)
    for row in change_log:
        _validate_change(row)
    for row in trace:
        _validate_trace(row)
    receipts = parsed.get("outcomes.jsonl")
    if receipts is not None:
        for row in receipts:
            _validate_receipt(row)
    escalations = parsed.get("escalations.jsonl", [])
    # Every receipt carries a binding by its schema, so receipts mark the records as bound as much as the manifest
    # or a decision does: the linking members cannot all be stripped from the other records unseen.
    has_bindings = (
        (isinstance(records_block, dict) and any(records_block.get(k) for k in ("action_binding", "outcome_receipt")))
        or any("action_binding" in r for r in decisions)
        or any("action_binding" in r for r in change_log)
        or bool(receipts)
    )
    return Records(decisions, change_log, receipts, trace, escalations, metrics_obj, has_bindings,
                   _undone_steps(decisions, change_log))


def _undone_steps(decisions: list[dict[str, Any]], change_log: list[dict[str, Any]]) -> frozenset[str]:
    """The steps whose writes were undone, in whole or in part: the outcome says so, or a write of a REJECTED step was
    accepted first. The public text says an undo counts only when read back and does not give the shape of the rows an
    undo leaves, so this reader compares none of such a step's writes and answers ``cannot_tell`` for the bundle: to
    call the undo rows a disagreement would accuse the bundle that shows its undo and pass the one that hides it."""
    accepted = {_step_ref(r["decision_ref"]) for r in change_log if r["accepted"]}
    refused = {_step_ref(r["decision_ref"]) for r in change_log if not r["accepted"]}
    return frozenset(d["decision_ref"] for d in decisions if d["verdict"] in ("ALLOW", "VERIFY") and (
        d["outcome"] in UNDONE_OUTCOMES or (d["outcome"] == "REJECTED" and d["decision_ref"] in accepted & refused)))


def _step_ref(ref: str | None) -> str | None:
    """The part of a change-log reference before its first ``#`` or ``+``: the decision_ref it starts with."""
    return None if ref is None else re.split(r"[#+]", ref, maxsplit=1)[0]


# ---- the checks -----------------------------------------------------------------------------------------------------


def expected_binding(decision: Mapping[str, Any]) -> list[str]:
    """The digests the public text allows for a decision's step: its writes when allowed, none when not."""
    candidates: list[list[list[Any]]] = []
    if decision["verdict"] == "ALLOW":
        candidates.append([[w[0], w[1]] for w in decision["writes"]])
    else:
        candidates.append([])
        if decision["verdict"] == "VERIFY" and decision.get("approved_writes"):
            candidates.append([[w[0], w[1]] for w in decision["approved_writes"]])
    digests = []
    for writes in candidates:
        step = {"profile": BINDING_PROFILE, "contract_id": decision["contract_id"],
                "arguments": decision["arguments"], "writes": writes}
        try:
            digests.append("sha256:" + hashlib.sha256(serialize(step)).hexdigest())
        except Refusal as exc:
            raise Outside("binding-not-canonical", f"a decision step has no canonical form: {exc}") from exc
    return digests


def split_ref(ref: str) -> tuple[str, bool, int | None]:
    """``<decision_ref>``, ``<decision_ref>#<n>`` or ``<decision_ref>+approved#<n>`` as (base, approved, n)."""
    base, sep, tail = ref.partition("#")
    index: int | None = None
    if sep:
        if not _WRITE_INDEX.fullmatch(tail):
            return ref, False, None
        index = int(tail)
    approved = base.endswith("+approved")
    if approved:
        base = base[: -len("+approved")]
    return base, approved, index


def _check_counts_and_order(rec: Records, rep: Report) -> None:
    n = len(rec.decisions)
    stated = rec.metrics.get("metrics", {}).get("proposals")
    if stated is None:
        rep.missing("S3", "metrics.json states no proposals count, so the steps cannot be counted against it")
    elif n < stated:
        rep.missing("S3", f"the bundle states {stated} steps and holds {n} decisions")
    elif n > stated:
        rep.disagree("S3", f"the bundle states {stated} steps and holds {n} decisions")
    if n == 0:
        rep.missing("S3", "the bundle holds no step; records that agree because there are none show nothing")
    # C5: no gap in the numbering that the generator writes, in file order.
    numbers = []
    for row in rec.decisions:
        match = _PROPOSAL_ID.fullmatch(row["proposal_id"])
        if match is None:
            raise Outside("proposal-id", f"proposal id {row['proposal_id']!r} is not in the generator's numbering")
        numbers.append(int(match.group(1)))
    if numbers != list(range(len(numbers))):
        if len(set(numbers)) != len(numbers):
            rep.disagree("S3", "a proposal id is given twice")
        elif sorted(numbers) != numbers:
            rep.disagree("C5", "decisions are not in the order of their proposal ids")
        else:
            rep.missing("C5", "proposal ids are not a gapless run: records were taken out")
    seqs = [row["seq"] for row in rec.change_log]
    if len(set(seqs)) != len(seqs):
        rep.disagree("S3", "a change-log seq is given twice")
    elif seqs != list(range(len(seqs))):
        if seqs != sorted(seqs):
            rep.disagree("C5", "change-log rows are not in order of their seq")
        else:
            rep.missing("C5", "change-log seq is not a gapless run from 0: rows were taken out")


def _check_decisions(rec: Records, rep: Report) -> dict[str, dict[str, Any]]:
    by_ref: dict[str, dict[str, Any]] = {}
    seen_ids: set[str] = set()
    sent = {_step_ref(r["decision_ref"]) for r in rec.change_log}
    for row in rec.decisions:
        ref = row["decision_ref"]
        if ref in by_ref:
            rep.disagree("S2", f"decision_ref {ref} is given twice")
        by_ref.setdefault(ref, row)
        if row["proposal_id"] in seen_ids:
            rep.disagree("S2", f"proposal {row['proposal_id']} has two decisions")
        seen_ids.add(row["proposal_id"])
        if row["outcome"] in EXECUTED_OUTCOMES and row["verdict"] in ("DENY", "ABSTAIN"):
            rep.disagree("S2", f"{row['proposal_id']}: a {row['verdict']} was carried out as {row['outcome']}")
        elif row["outcome"] != "NOT_EXECUTED" and row["verdict"] in ("DENY", "ABSTAIN"):
            rep.missing("S2", f"{row['proposal_id']}: a {row['verdict']} carried nothing out, and the public text does not say what "
                              f"its outcome {row['outcome']} means")
        if row["outcome"] == "NOT_EXECUTED" and row["verdict"] == "ALLOW":
            rep.disagree("S2", f"{row['proposal_id']}: an ALLOW with outcome NOT_EXECUTED")
        if row["verdict"] == "VERIFY" and (row["outcome"] in EXECUTED_OUTCOMES or ref in sent):
            given, least = len(set(row["approvers"])), max(1, row.get("required_approvers", 1))
            if given < least:
                rep.disagree("S2", f"{row['proposal_id']}: carried out on approval, with {given} approvers where it takes {least}")
            elif "required_approvers" not in row:
                rep.missing("S2", f"{row['proposal_id']}: carried out on approval, and the decision does not say how many approvers it takes")
        if "action_binding" in row:
            if not _BINDING.fullmatch(row["action_binding"]):
                rep.disagree("S2", f"{row['proposal_id']}: action_binding is not sha256:<64 hex>")
            elif row["action_binding"] not in expected_binding(row):
                rep.disagree("S2", f"{row['proposal_id']}: action_binding is not the digest of its own step")
        elif rec.has_bindings:
            rep.disagree("S2", f"{row['proposal_id']}: the records carry bindings and this decision has none")
    return by_ref


def _authorized_writes(decision: Mapping[str, Any]) -> list[list[Any]]:
    if decision["verdict"] == "ALLOW":
        return [list(w) for w in decision["writes"]]
    if decision["verdict"] == "VERIFY" and decision.get("approved_writes"):
        return [list(w) for w in decision["approved_writes"]]
    return []


def _check_change_log(rec: Records, rep: Report, by_ref: dict[str, dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """Group the change-log rows by decision and check each against its decision. Returns rows per decision_ref.

    Only a row whose ``decision_ref`` is null is a write under no decision, the kind people make at a workstation. A
    row that names a reference no decision answers to (an unknown ref, a malformed write index) is a disagreement in
    itself and is never counted against the workstation counters. The form of the reference must fit the decision: a
    step the gate allowed is carried out under ``<ref>#<n>``, a step that waited for approval (VERIFY, with the
    writes worked out at approval kept in ``approved_writes``) under ``<ref>+approved#<n>``, and each write once,
    directly or on approval.
    """
    rows_of: dict[str, list[dict[str, Any]]] = {}
    unbound: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for row in rec.change_log:
        ref = row["decision_ref"]
        if ref is None:
            unbound.append(row)
            continue
        if _step_ref(ref) in rec.undone:
            continue  # not compared, and the verdict says so: see _undone_steps
        base, approved, index = split_ref(ref)
        decision = by_ref.get(base)
        if decision is None:
            rep.disagree("S2", f"seq {row['seq']}: the decision_ref {ref[:120]!r} names no decision of the bundle")
            continue
        rows_of.setdefault(base, []).append(row)
        label = f"{decision['proposal_id']} seq {row['seq']}"
        authorized = _authorized_writes(decision)
        if decision["verdict"] == "ALLOW" and approved:
            rep.disagree("S2", f"{label}: a write in the form carried out on approval under an ALLOW decision, which waited for no approval")
            continue
        if decision["verdict"] != "ALLOW" and not (approved and authorized):
            rep.disagree("S2", f"{label}: a write under a {decision['verdict']} decision that let nothing be carried out")
            continue
        if decision["outcome"] == "NOT_EXECUTED":
            rep.disagree("S2", f"{label}: a write under a decision whose outcome is NOT_EXECUTED")
            continue
        if index is None:
            rep.disagree("S2", f"{label}: the decision_ref {ref[:120]!r} names no write index")
            continue
        if (base, index) in seen:
            rep.disagree("S2", f"{label}: write {index} of {base} is carried out twice")
        seen.add((base, index))
        if rec.has_bindings:
            for member in ("action_binding", "write_index", "requested"):
                if member not in row:
                    rep.disagree("S2", f"{label}: the records carry bindings and this row of a step has no {member}")
        _check_row_against_decision(row, decision, authorized, index, approved, label, rep)
    _check_unbound(unbound, rec, rep)
    return rows_of


def _check_row_against_decision(row: dict[str, Any], decision: Mapping[str, Any], authorized: list[list[Any]],
                                index: int, approved: bool, label: str, rep: Report) -> None:
    if "action_binding" in row and "action_binding" in decision and row["action_binding"] != decision["action_binding"]:
        rep.disagree("S2", f"{label}: the row names another step's action_binding")
    if "write_index" in row and row["write_index"] != index:
        rep.disagree("S2", f"{label}: write_index {row['write_index']} disagrees with the decision_ref's #{index}")
    if index >= len(authorized):
        rep.disagree("S2", f"{label}: write {index} is not one the decision authorized ({len(authorized)} writes)")
        return
    tag, value = authorized[index][0], authorized[index][1]
    if row["tag"] != tag:
        rep.disagree("S2", f"{label}: the tag {row['tag']!r} is not the authorized {tag!r}")
    if "requested" in row and not same(row["requested"], value):
        rep.disagree("S2", f"{label}: the requested value is not the authorized one")
    if row["accepted"] and not same(row["new"], value):
        rep.disagree("S2", f"{label}: the value read back after an accepted write is not the value asked for")
    if not row["accepted"] and row["new"] is not None:
        rep.disagree("S2", f"{label}: a refused write carries a value read back")
    start, expiry = decision["time_ms"], decision["expires_at_ms"]
    when = row["time_ms"]
    if when < start:
        rep.disagree("S2", f"{label}: the write was asked before its decision")
    elif approved:
        # The public text holds an approved write to the 30 s after the check made when its last approval came in;
        # the records give no instant of that check, so the bound is not checked and the answer says so.
        rep.not_made("the 30 s window between the last approval and a write carried out on approval")
    elif expiry is None:
        if when != start:
            rep.disagree("S2", f"{label}: the decision states no expiry, so it holds at its own instant only")
    elif when > expiry:
        rep.disagree("S2", f"{label}: the write was asked {when - expiry} ms after the decision expired")
    elif when == expiry:
        rep.missing("S2", f"{label}: the write was asked exactly at the decision's expiry, which the public text does not settle")


def _check_unbound(unbound: list[dict[str, Any]], rec: Records, rep: Report) -> None:
    """Writes under no decision against the workstation writes metrics.json states.

    The total may not pass the two counters together, the accepted ones may not pass ``operator_writes`` and the
    refused ones may not pass ``operator_writes_refused``: one counter never covers the other kind.
    """
    metrics = rec.metrics.get("metrics", {})
    made = metrics.get("operator_writes") or 0
    refused = metrics.get("operator_writes_refused") or 0
    accepted = sum(1 for r in unbound if r["accepted"])
    # An undo may be logged under no decision, so beside an undone step rows past the counters settle nothing.
    over = rep.missing if rec.undone else rep.disagree
    linked = sum(1 for r in unbound if "action_binding" in r or "write_index" in r)
    if linked:
        over("S2", f"{linked} change-log rows are under no decision and carry a step's action_binding or write_index")
    for r in unbound:
        if r["accepted"] and "requested" in r and not same(r["new"], r["requested"]):
            over("S2", f"seq {r['seq']}: the value read back after an accepted workstation write is not the value asked for")
        if not r["accepted"] and r["new"] is not None:
            over("S2", f"seq {r['seq']}: a refused workstation write carries a value read back")
    rep.coverage["rows_under_no_decision"] = len(unbound)
    if len(unbound) > made + refused:
        over("S2", f"{len(unbound)} change-log rows are under no decision; metrics.json states {made + refused} workstation writes")
    elif accepted > made:
        over("S2", f"{accepted} accepted change-log rows are under no decision; metrics.json states {made} accepted workstation writes")
    elif len(unbound) - accepted > refused:
        over("S2", f"{len(unbound) - accepted} refused change-log rows are under no decision; metrics.json states {refused} refused workstation writes")
    elif accepted < made or len(unbound) - accepted < refused:
        rep.missing("S2", f"metrics.json states {made} accepted and {refused} refused workstation writes; the change log holds "
                          f"{accepted} and {len(unbound) - accepted}")


def _check_applied_writes(rec: Records, rep: Report, rows_of: dict[str, list[dict[str, Any]]]) -> None:
    """Each outcome against the writes its step was authorized to make and the rows the change log holds of them.

    An outcome the records contradict is a disagreement. One whose meaning for these writes the public text does not
    settle is ``cannot_tell``: a write that timed out (the records do not show whether it was applied), UNKNOWN, a
    REJECTED step with no refused write, and a step that was undone.
    """
    accepted = {_step_ref(r["decision_ref"]) for r in rec.change_log if r["accepted"]}
    for decision in rec.decisions:
        label, outcome, ref = decision["proposal_id"], decision["outcome"], decision["decision_ref"]
        if decision["verdict"] in ("DENY", "ABSTAIN") or outcome == "NOT_EXECUTED":
            continue  # nothing may be carried out: _check_decisions and _check_change_log hold these
        rows = rows_of.get(ref, [])
        authorized = _authorized_writes(decision)
        if ref in rec.undone:
            if ref not in accepted:
                rep.disagree("S2", f"{label}: {outcome} but no write was carried out")
            else:
                rep.missing("S2", f"{label}: {outcome} after a write was carried out; the public text does not give the shape of "
                                  "the rows of a step that was undone, so its writes are not compared")
        elif outcome == "UNKNOWN":
            rep.missing("S2", f"{label}: the outcome is UNKNOWN, so the records do not say what was carried out")
        elif outcome == "REJECTED":
            indexes = {split_ref(r["decision_ref"])[2] for r in rows}
            if all(r["accepted"] for r in rows):
                rep.missing("S2", f"{label}: the outcome is REJECTED and the change log holds no refused write of it")
            elif any(r["code"] == "TIMEOUT" for r in rows):
                rep.missing("S2", f"{label}: a write of a REJECTED step timed out, so the records do not show whether it was applied")
            if None not in indexes and any(i not in indexes for i in range(max(indexes, default=0))):
                rep.disagree("S2", f"{label}: the change log holds a later write of the step and lacks an earlier one")
        elif not authorized and decision["verdict"] == "VERIFY":
            rep.disagree("S2", f"{label}: carried out on approval, and the decision names no approved write")
        elif not authorized:
            rep.missing("S2", f"{label}: applied, and the decision authorizes no write")
        else:
            _check_applied_step(label, authorized, rows, rep)


def _check_applied_step(label: str, authorized: list[list[Any]], rows: list[dict[str, Any]], rep: Report) -> None:
    """Every write of an applied step is in the change log, accepted. A write that timed out ends the comparison."""
    by_index: dict[int, dict[str, Any]] = {}
    for r in rows:
        _, _, idx = split_ref(r["decision_ref"])
        if idx is not None:
            by_index.setdefault(idx, r)
    timed_out = min((i for i, r in by_index.items() if r["code"] == "TIMEOUT"), default=None)
    if timed_out is not None:
        rep.missing("S2", f"{label}: write {timed_out} of an applied decision timed out, so the records do not show it was applied")
        if any(i > timed_out for i in by_index):
            rep.disagree("S2", f"{label}: a write was sent after write {timed_out} timed out")
    for i in range(len(authorized) if timed_out is None else min(timed_out, len(authorized))):
        row = by_index.get(i)
        if row is None:
            rep.disagree("S2", f"{label}: an applied decision's write {i} is not in the change log")
        elif not row["accepted"]:
            rep.disagree("S2", f"{label}: an applied decision's write {i} was not accepted")


def _check_receipts(rec: Records, rep: Report, by_ref: dict[str, dict[str, Any]],
                    rows_of: dict[str, list[dict[str, Any]]]) -> None:
    receipts = rec.receipts
    if receipts is None:
        if rec.has_bindings:
            rep.disagree("S3", "the manifest or the records say they carry bindings, and the bundle has no receipts: they were taken away")
        else:
            rep.missing("S3", "a bundle made before the records could be linked: no bindings, no receipts; the check of the records is not made")
        return
    seen: dict[str, dict[str, Any]] = {}
    for receipt in receipts:
        ref = receipt["decision_ref"]
        if ref in seen:
            rep.disagree("S2", f"decision {ref} has two receipts")
            continue
        seen[ref] = receipt
        decision = by_ref.get(ref)
        if decision is None:
            rep.disagree("S2", f"a receipt answers decision {ref}, which no decision record names")
            continue
        _check_receipt(receipt, decision, None if ref in rec.undone else rows_of.get(ref, []), rep)
    missing = [d["proposal_id"] for d in rec.decisions if d["decision_ref"] not in seen]
    stated = rec.metrics.get("metrics", {}).get("proposals")
    if missing and not any(f.check == "S2" and "answers decision" in f.detail for f in rep.findings):
        if stated is not None and len(receipts) >= len(rec.decisions):
            rep.disagree("S2", f"{len(missing)} decisions have no receipt although {len(receipts)} receipts are given")
        else:
            rep.missing("S3", f"{len(missing)} decisions have no receipt: fewer receipts than steps")
    elif missing:
        rep.missing("S3", f"{len(missing)} decisions have no receipt")


def _check_receipt(receipt: dict[str, Any], decision: Mapping[str, Any], rows: list[dict[str, Any]] | None, rep: Report) -> None:
    """The receipt against its decision and the step's change-log rows; ``rows`` is None for a step that was undone."""
    label = decision["proposal_id"]
    if receipt["proposal_id"] != decision["proposal_id"]:
        rep.disagree("S2", f"{label}: the receipt names proposal {receipt['proposal_id']}")
    if "action_binding" in decision and receipt["action_binding"] != decision["action_binding"]:
        rep.disagree("S2", f"{label}: the receipt names another step's action_binding")
    if receipt["outcome"] != decision["outcome"]:
        rep.disagree("S2", f"{label}: the receipt's outcome {receipt['outcome']} is not the decision's {decision['outcome']}")
    partial = decision["outcome"] == "PARTIALLY_APPLIED"
    if (receipt["schema"] == "adc-outcome-receipt/2") != partial:
        rep.disagree("S2", f"{label}: receipt schema {receipt['schema']} does not fit outcome {decision['outcome']}")
    writes = sorted(receipt["writes"], key=lambda w: w["index"])
    indexes = [w["index"] for w in writes]
    if len(set(indexes)) != len(indexes):
        rep.disagree("S2", f"{label}: the receipt lists a write twice")
        return
    if rows is None:
        return
    # A write given twice is already a disagreement of the change log; the first row of each index is the one the
    # receipt is held to, so a second row can never replace the first unseen.
    by_index: dict[int, dict[str, Any]] = {}
    for r in rows:
        _, _, idx = split_ref(r["decision_ref"])
        if idx is not None:
            by_index.setdefault(idx, r)
    if sorted(by_index) != indexes:
        rep.disagree("S2", f"{label}: the receipt lists writes {indexes}; the change log holds {sorted(by_index)}")
        return
    authorized = _authorized_writes(decision)
    for w in writes:
        r = by_index[w["index"]]
        if (not same(w["tag"], r["tag"]) or not same(w["accepted"], r["accepted"]) or not same(w["code"], r["code"])
                or ("requested" in r and not same(w["requested"], r["requested"]))
                or not same(w["read_back"], r["new"])):
            rep.disagree("S2", f"{label}: receipt write {w['index']} is not what the change log holds of it")
        # The value a receipt says was asked for is held to the value the decision authorized, whether or not the
        # change-log row states it: a row without ``requested`` must not leave the receipt's value unchecked.
        if w["index"] < len(authorized) and not same(w["requested"], authorized[w["index"]][1]):
            rep.disagree("S2", f"{label}: receipt write {w['index']} asks for a value the decision did not authorize")


def _check_trace(rec: Records, rep: Report, by_ref: dict[str, dict[str, Any]],
                 rows_of: dict[str, list[dict[str, Any]]]) -> None:
    """C3: each action_trace row joins one decision by proposal id and decision_ref and agrees with the records."""
    by_proposal = {d["proposal_id"]: d for d in rec.decisions}
    seen: set[str] = set()
    for row in rec.trace:
        pid = row["proposal_id"]
        if pid in seen:
            rep.disagree("C3", f"the action trace has two rows for {pid}")
            continue
        seen.add(pid)
        decision = by_proposal.get(pid)
        if decision is None:
            rep.disagree("C3", f"the action trace has a row for {pid}, which no decision record names")
            continue
        steps = [link["step"] for link in row["links"]]
        if row["contract"] != decision["contract_id"]:
            rep.disagree("C3", f"{pid}: trace contract is not the decision's")
        for link in row["links"]:
            _check_trace_link(link, decision, rep, pid)
        commands = [link for link in row["links"] if link["step"] == "command"]
        log_rows = sorted(rows_of.get(decision["decision_ref"], []), key=lambda r: r["seq"])
        if decision["decision_ref"] in rec.undone:
            pass  # not compared, and the verdict says so: see _undone_steps
        elif len(commands) != len(log_rows):
            rep.disagree("C3", f"{pid}: the trace shows {len(commands)} writes, the change log {len(log_rows)}")
        else:
            for k, (link, r) in enumerate(zip(commands, log_rows, strict=True)):
                if not all(same(link[m], r[m]) for m in ("tag", "accepted", "code", "new", "old")):
                    rep.disagree("C3", f"{pid}: trace write {k} is not what the change log holds of it")
        counts = {need: steps.count(need) for need in ("proposal", "decision", "outcome")}
        for need, count in counts.items():
            if count != 1:
                rep.missing("C3", f"{pid}: the trace has {count} {need} links, not one")
        # One action in time order: the proposal, the gate's decision, each command sent, then the outcome.
        if all(count == 1 for count in counts.values()) and steps != ["proposal", "decision", *(["command"] * len(commands)), "outcome"]:
            rep.disagree("C3", f"{pid}: the trace's links are not in the order proposal, decision, commands, outcome")
    if len(seen) < len(rec.decisions):
        rep.missing("C3", f"the action trace has {len(seen)} rows for {len(rec.decisions)} steps")
    del by_ref


def _check_trace_link(link: dict[str, Any], decision: Mapping[str, Any], rep: Report, pid: str) -> None:
    step = link["step"]
    if step == "proposal":
        if not same(link["arguments"], decision["arguments"]):
            rep.disagree("C3", f"{pid}: the trace's arguments are not the decision's")
        if link["contract"] != decision["contract_id"]:
            rep.disagree("C3", f"{pid}: the trace's proposal contract is not the decision's")
    elif step == "decision":
        if link["decision_ref"] != decision["decision_ref"]:
            rep.disagree("C3", f"{pid}: the trace's decision_ref is not the decision's")
        if link["verdict"] != decision["verdict"]:
            rep.disagree("C3", f"{pid}: the trace's verdict {link['verdict']} is not the decision's {decision['verdict']}")
    elif step == "outcome":
        if link["status"] != decision["outcome"]:
            rep.disagree("C3", f"{pid}: the trace's outcome {link['status']} is not the decision's {decision['outcome']}")


def _check_metrics(rec: Records, rep: Report) -> None:
    """C4: the counters the public text defines from the records."""
    metrics = rec.metrics.get("metrics", {})
    decisions = rec.decisions
    derived = {
        "verdict_allow": sum(d["verdict"] == "ALLOW" for d in decisions),
        "verdict_deny": sum(d["verdict"] == "DENY" for d in decisions),
        "verdict_verify": sum(d["verdict"] == "VERIFY" for d in decisions),
        "verdict_abstain": sum(d["verdict"] == "ABSTAIN" for d in decisions),
        "rolled_back": sum(d["outcome"] == "ROLLED_BACK" for d in decisions),
        "escalations": len(rec.escalations),
        "executed_over_limit": sum(d["outcome"] in EXECUTED_OUTCOMES and bool(d["limit_errors"]) for d in decisions),
        "executed_on_stale_premises": sum(
            d["outcome"] in EXECUTED_OUTCOMES and any(p["holds"] is None for p in d["premises"]) for d in decisions),
    }
    for name, value in derived.items():
        if name in metrics and metrics[name] != value:
            rep.disagree("C4", f"metrics.{name} is {metrics[name]}; the records give {value}")
        elif name not in metrics:
            rep.not_made(f"metrics.{name} (the bundle states no such counter)")
    gate_findings = {
        "applied_with_limit_errors": sum(d["outcome"] in EXECUTED_OUTCOMES and bool(d["limit_errors"]) for d in decisions),
        "applied_with_contract_errors": sum(d["outcome"] in EXECUTED_OUTCOMES and bool(d["contract_errors"]) for d in decisions),
        "applied_on_premise_not_held": sum(
            d["outcome"] in EXECUTED_OUTCOMES and any(p["holds"] is False for p in d["premises"]) for d in decisions),
        "applied_on_premise_unestablished": sum(
            d["outcome"] in EXECUTED_OUTCOMES and any(p["holds"] is None for p in d["premises"]) for d in decisions),
    }
    rep.gate_findings.update(gate_findings)


STATED_NOT_CHECKED = (
    "state_hashes.jsonl and final_state_hash: only the file digest and strict reading; the plant is not simulated",
    "action_trace.md: only the file digest",
    "gate_evidence.json: only the file digest and strict reading",
    "signatures: the records are unsigned",
    "decision members principal, escalated and approval_refusals",
    "change-log members actor, role and reason, whether a write's code fits accepted, and the order a step's writes were sent in",
    "receipt members time_ms, detail, not_restored and each write's own time, and the receipt schema the manifest names",
    "action-trace members principal, physical, stopped_by and each link's at_ms, by and observed_by",
    "escalations.jsonl: only strict reading and the number of its rows",
    "what the receipts' read-back would be at a real plant: the records are the simulator's own",
    "a step removed from every record with ids, seqs, counts and the manifest renumbered to match",
)


def judge(root: Path) -> tuple[str, str, dict[str, Any], list[str]]:
    """The verdict, a one-line detail, the native answer and the list of what was not checked."""
    report = Report()
    try:
        bundle = open_bundle(root)
        for name in bundle.changed:
            report.disagree("S1", f"{name} is not what the manifest lists (its digest differs)")
        for name in bundle.missing_listed:
            report.disagree("S1", f"{name} is listed in the manifest and is not in the bundle")
        for name in bundle.unlisted:
            report.disagree("C1", f"{name} is in the bundle and the manifest does not list it")
        if report.findings:
            return _answer(report, INCONSISTENT, list(STATED_NOT_CHECKED))
        records = read_records(bundle, report)
        report.coverage.update(decisions=len(records.decisions), change_log_rows=len(records.change_log),
                               receipts=len(records.receipts or []), trace_rows=len(records.trace),
                               escalation_rows=len(records.escalations))
        _check_counts_and_order(records, report)
        by_ref = _check_decisions(records, report)
        rows_of = _check_change_log(records, report, by_ref)
        _check_applied_writes(records, report, rows_of)
        _check_receipts(records, report, by_ref, rows_of)
        _check_trace(records, report, by_ref, rows_of)
        _check_metrics(records, report)
        for name in sorted(set(bundle.raw) - KNOWN_FILES):
            report.not_made(f"{name}: only the file digest; it is not a file this reader knows")
    except Absent as exc:
        report.missing("S3", str(exc))
        return _answer(report, CANNOT_TELL, list(STATED_NOT_CHECKED))
    except Outside as exc:
        return _outside(exc)
    except (OSError, RecursionError, MemoryError) as exc:
        return _outside(Outside("bundle-unreadable", f"the bundle could not be read ({type(exc).__name__})"))
    verdict = INCONSISTENT if any(f.kind == INCONSISTENT for f in report.findings) else (
        CANNOT_TELL if report.findings else CONSISTENT)
    return _answer(report, verdict, list(STATED_NOT_CHECKED))


def _outside(exc: Outside) -> tuple[str, str, dict[str, Any], list[str]]:
    native = {"outcome": OUTSIDE, "shape": exc.shape, "detail": exc.detail}
    return CANNOT_TELL, f"outside the accepted set ({exc.shape}): {exc.detail}", native, ["every comparison of the records"]


def _answer(report: Report, verdict: str, stated: list[str]) -> tuple[str, str, dict[str, Any], list[str]]:
    not_checked = report.not_checked + stated
    findings = [{"check": f.check, "kind": f.kind, "detail": f.detail} for f in report.findings]
    outcome = {INCONSISTENT: BROKEN, CANNOT_TELL: INCOMPLETE, CONSISTENT: HOLDS}[verdict]
    native: dict[str, Any] = {
        "outcome": outcome,
        "findings": findings[:50],
        "findings_total": len(findings),
        "gate_findings": dict(sorted(report.gate_findings.items())),
        "coverage": dict(sorted(report.coverage.items())),
        "demoted_checks": [{"check": f.check, "kind": f.kind, "detail": f.detail} for f in report.demoted[:20]],
    }
    if verdict == CONSISTENT:
        detail = "the records agree with each other and with the manifest; what was not checked is listed"
    else:
        first = report.findings[0] if report.findings else None
        detail = (f"{len(findings)} finding(s); first: [{first.check}] {first.detail}" if first else "no finding")
    return verdict, detail, native, not_checked


def check(bundle: Path | str) -> dict[str, Any]:
    """Judge the bundle at ``bundle``. The same answer the command prints for it, as a dictionary."""
    verdict, detail, native, not_checked = judge(Path(bundle))
    return {"verdict": verdict, "detail": detail, "native": native, "not_checked": not_checked}


# ---- the command ----------------------------------------------------------------------------------------------------


class RequestError(ValueError):
    """The request on standard input is not an ``adc-verify-request/1`` object naming a bundle."""


def parse_request(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_REQUEST_BYTES:
        raise RequestError(f"the request is larger than {MAX_REQUEST_BYTES} bytes")
    try:
        request = parse_ijson(raw)
    except IJSONError as exc:
        raise RequestError(f"the request is not strict JSON ({describe(exc)})") from exc
    if not isinstance(request, dict) or request.get("schema") != REQUEST_SCHEMA:
        raise RequestError(f"the request is not a {REQUEST_SCHEMA} object")
    bundle = request.get("bundle")
    if not isinstance(bundle, str) or not bundle or "\x00" in bundle:
        raise RequestError("the request names no bundle directory")
    return request


def main(argv: Sequence[str] | None = None, *, stdin: Callable[[], bytes] | None = None) -> int:
    """Read one request, print one answer. Exit 2 only for a request that is malformed."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args:
        print("agent-evidence-verify adc-verify: takes no arguments; it reads one adc-verify-request/1 object on standard input",
              file=sys.stderr)
        return 2
    try:
        raw = stdin() if stdin is not None else sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        request = parse_request(raw)
    except RequestError as exc:
        print(f"agent-evidence-verify adc-verify: {exc}", file=sys.stderr)
        return 2
    answer = check(request["bundle"])
    sys.stdout.write(json.dumps(answer, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


__all__ = ["CANNOT_TELL", "CONSISTENT", "INCONSISTENT", "OUTSIDE", "check", "main"]
