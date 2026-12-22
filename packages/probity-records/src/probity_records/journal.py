"""A hash-chained journal of DSSE-signed in-toto statements, its signed checkpoint, and the
offline verifier an outsider runs over both.

Each line is one envelope. Its statement's predicate carries ``seq`` (1, 2, ...), ``prev`` (SHA-256
of the previous line's bytes, 64 zeros for the first) and ``at``, taken from the journal's ``Clock`` and never
earlier than the ``at`` of any line already in the file, so a writer whose clock stepped back keeps the chain in
order. A checkpoint is a signed statement
of the line count and the last line's hash: pinned by an outsider, it exposes a truncated or
rewritten journal.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

from . import sealed
from .authority import (
    GRANT_ALLOW,
    SessionKeys,
    Trust,
    check_authority,
    member_problem,
    signer_problems,
    signer_report,
)
from .clock import Clock, from_datetime, to_datetime
from .core import (
    _jcs,
    admitted_loads,
    call_args_of,
    exact_int,
    fsync_directory,
    is_utf8_text,
    load_public,
    open_envelope,
    sign_envelope,
    statement,
    unb64,
    value_key,
    write_all,
)
from .erasure import EnvelopeError
from .governance import GOVERNANCE_STEP, check_step
from .grants import body_problem, chain_digests, grant_digest, spend_of, ts
from .identifiers import identifier, same_identifier
from .identity import AUTONOMOUS, check_principals, sponsor_id, strict_shortfall
from .possession import DEFAULT_SKEW, duplicate_proofs
from .quorum import count_bindings
from .records import TOOL_CALL_RECORD, judge_approval_binding, judge_uncertain_effect
from .sealed import (
    ErasureRefused,
    FileSubjectKeys,
    SealedValueRefused,
    SubjectKeyReader,
    SubjectKeys,
)
from .signing import Delegation, SigningError

GENESIS = "0" * 64
CHECKPOINT_TYPE = identifier("agent-evidence-vectors/predicate/v1/tool-call-journal-checkpoint")
#: A producer's signed statement that ``dropped`` records it made never reached the journal, after line ``afterSeq``.
GAP_TYPE = identifier("agent-evidence-vectors/predicate/v1/tool-call-journal-gap")
#: A writer's signed statement that it removed a torn last line (``bytes`` long, ``tornSha256``) after ``afterSeq``.
TORN_TAIL_TYPE = identifier("agent-evidence-vectors/predicate/v1/tool-call-journal-torn-tail")
JOURNAL_SUBJECT = "tool-call-journal"
JOURNAL_FILE = "journal.jsonl"
#: Root-signed certificates for the session keys that signed lines of the journal (``signing.delegate``).
KEYS_FILE = "keys.jsonl"
#: The predicate types verify_journal re-judges in clear: a sealed value in one of them is refused. Held by sealed.py,
#: which imports none of these modules, so append, verify_journal and open_values read one list.
CHECKED_TYPES = sealed.CHECKED_TYPES
_checked = sealed.checked_type


def timestamp(ns: int) -> str:
    """The journal's form of a wall time given in nanoseconds: RFC 3339, UTC, microseconds, ``Z``."""
    return to_datetime(ns).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _at_ns(text: object) -> int | None:
    if not isinstance(text, str):
        return None
    try:
        return from_datetime(datetime.fromisoformat(text))
    except ValueError:
        return None


def _line_hash(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def _payload(envelope: Mapping[str, Any]) -> dict[str, Any]:
    return admitted_loads(unb64(envelope["payload"]))


def _whole_lines(path: Path) -> tuple[list[bytes], int]:
    """The lines of an append-only file up to its last newline, and the byte count of the torn tail after it.

    Each line is written with its newline in one append, durable on return, so bytes after the last newline are an
    append a killed writer never finished and nothing acted on: they are not a line. Every reader stops before them.
    """
    if not path.exists():
        return [], 0
    data = path.read_bytes()
    end = data.rfind(b"\n") + 1
    return data[:end].split(b"\n")[:-1], len(data) - end


def _written_lines(path: Path) -> list[bytes]:
    """The whole lines that are not blank, in order: the line at index ``seq - 1`` is the one with that ``seq``."""
    return [line for line in _whole_lines(path)[0] if line.strip()]


def _cut_torn_tail(fd: int, end: int) -> None:
    """Cut the file open at ``fd`` back to ``end``, the end of its last whole line, durably, before a line is
    appended: written after a torn tail, the new line would be glued onto it and the file would stay unreadable."""
    if os.fstat(fd).st_size > end:
        os.ftruncate(fd, end)
        os.fsync(fd)


class JournalHead(NamedTuple):
    """Where a journal ends: ``seq`` of its last line (0 when it has none) and ``digest``, the SHA-256 of that line's
    bytes (``GENESIS``, 64 zeros, when it has none), the ``prev`` the next line will carry."""

    seq: int
    digest: str


#: An int of more digits than this is shown in a message by its leading digits and its digit count. Far under 640
#: (sys.int_info.str_digits_check_threshold), the lowest int-to-str limit a process can set, so it holds under any.
_SHOWN_DIGITS = 40
_SHOWN_LEAD = 16
_LOG10_2 = 0.3010299956639812  # math.log10(2)


def _shown(value: object) -> str:
    """``value`` as a refusal message shows it, never raising and never long. A long int (any ``seq`` >= 0 is a member
    of ``expect_head``) is shown as its first digits and its exact digit count: ``repr`` of an int past
    ``sys.get_int_max_str_digits()`` digits raises ``ValueError``, which would replace the refusal it describes. The
    count is exact: ``number // 10**k`` has exactly ``digits - k`` digits for any ``k`` below ``digits``, and the bit
    length puts ``k`` a few digits short of the end, so only a short quotient is ever converted."""
    if not isinstance(value, int) or isinstance(value, bool):
        return repr(value)
    exact = int.__int__(value)  # an exact int, read without calling a subclass's own methods
    number = abs(exact)
    if number < 10**_SHOWN_DIGITS:
        return repr(exact)
    k = max(int((number.bit_length() - 1) * _LOG10_2) - _SHOWN_LEAD, 0)
    top = str(number // 10**k)
    return f"{'-' if exact < 0 else ''}{top[:_SHOWN_LEAD]}... ({k + len(top)} digits)"


class JournalHeadMismatch(Exception):
    """``journal_head_mismatch``: an append whose ``expect_head`` is not the journal's head, refused under the lock with
    nothing of the caller's written. ``expected`` is what the caller expected; ``head`` is the journal's head."""

    def __init__(self, expected: int | str, head: JournalHead) -> None:
        super().__init__(f"journal_head_mismatch: expected {_shown(expected)}, the head is line {_shown(head.seq)} "
                         f"with digest {head.digest}")
        self.expected = expected
        self.head = head

    def __reduce__(self) -> tuple[Any, ...]:
        # pickle and copy rebuild an exception as cls(*self.args), and args holds the one message: rebuild from the
        # constructor's own arguments instead, so the refusal crosses a process pool as itself. The one thing the
        # constructor does not rebuild is the notes a caller added; the state names them without reading the
        # instance namespace, which the passport mutation harness refuses in any scanned module.
        notes = getattr(self, "__notes__", None)
        return type(self), (self.expected, self.head), None if notes is None else {"__notes__": notes}


class Erasure(NamedTuple):
    """What ``Journal.erase`` or ``Journal.finish_erasures`` did: the erase line's ``envelope`` and its ``line`` (seq),
    None for ``finish_erasures``; the handles whose keys were ``destroyed`` (sorted); ``incomplete``, each
    (handle, reason) whose destruction failed (sorted), which ``finish_erasures`` retries; and ``refused``, each
    (line, ``erase_unverified``) for an erase line whose signature does not verify under the journal's writer key
    (``erasure_refused:erase_unverified``), whose keys ``finish_erasures`` destroys only on a call made while the
    signer's root is the root that signed the line. ``erase`` returns it empty."""

    envelope: dict[str, Any] | None
    line: int | None
    destroyed: list[str]
    incomplete: list[tuple[str, str]]
    refused: list[tuple[int, str]]


class JournalLineUnreadable(Exception):
    """``journal_line_unreadable``: a whole line after the last line this instance admitted is not one it can chain
    after, so the head is not known and nothing is written. ``offset`` is the byte where the admitted lines end,
    ``line`` the position the refused line would take, ``reason`` the first clause it fails (``parse``, ``seq``,
    ``prev`` or ``erases``), ``size`` its byte count with its line feed and ``sha256`` the hex digest of its bytes
    without it. The line is never skipped or cut: every later call refuses alike until the bytes from ``offset`` are
    moved aside. ``erasure`` is what ``finish_erasures`` destroyed for the lines admitted before it, None from every
    other raiser."""

    def __init__(self, offset: int, line: int, reason: str, size: int, sha256: str,
                 erasure: Erasure | None = None) -> None:  # fmt: skip
        super().__init__(f"journal_line_unreadable: line {_shown(line)} at byte {_shown(offset)} is refused for "
                         f"{reason} ({_shown(size)} bytes, sha256 {sha256}); nothing was written")
        self.offset, self.line, self.reason, self.size, self.sha256 = offset, line, reason, size, sha256
        self.erasure = erasure

    def __reduce__(self) -> tuple[Any, ...]:
        notes = getattr(self, "__notes__", None)  # the one thing the constructor does not rebuild (see JournalHeadMismatch)
        return (type(self), (self.offset, self.line, self.reason, self.size, self.sha256, self.erasure),
                None if notes is None else {"__notes__": notes})


class JournalAppendInadmissible(ValueError):
    """``journal_append_inadmissible``: the line an append would write is not one the package's reader admits (the
    ``detail`` names the jcs-admit defect, or ``not_json:<type>`` for a value JSON cannot hold); nothing is written."""

    def __init__(self, detail: str) -> None:
        super().__init__(f"journal_append_inadmissible: {detail}")
        self.detail = detail

    def __reduce__(self) -> tuple[Any, ...]:
        notes = getattr(self, "__notes__", None)  # the one thing the constructor does not rebuild (see JournalHeadMismatch)
        return type(self), (self.detail,), None if notes is None else {"__notes__": notes}


class _Cache(NamedTuple):
    """What one instance knows of the file, as one value: the end of the admitted lines, the seq and digest of the last
    one, where that line starts and the running hash of the bytes from there to ``offset`` (a refresh compares it, so a
    file replaced or rewritten at its head is read again from byte 0), and the latest ``at`` read."""

    offset: int
    seq: int
    head: str
    anchor_start: int
    anchor: Any  # hashlib sha256 of the bytes [anchor_start, offset); copied before it is extended, never mutated
    last_at: int
    erased: Mapping[str, int]  # handle -> seq of the admitted line whose erases member names it; replaced, never mutated


_EMPTY = _Cache(0, 0, GENESIS, 0, hashlib.sha256(), 0, {})
#: The written form of an `at` (``timestamp(0)``), standing in for the one a line will carry when it is judged early.
_AT_FORM = "1970-01-01T00:00:00.000000Z"


def _admit(line: bytes, state: _Cache) -> _Cache:
    """The cache after the whole ``line`` (its line feed included), or ``JournalLineUnreadable``. The one rule every
    refresh folds and every write applies to its own line: blank (ASCII whitespace) is not a line; otherwise the line
    must parse as a statement with a predicate object, its seq must be the exact int one more than the head's, its
    prev the head's digest, and an ``erases`` member must be one ``sealed.erases_refusal`` admits (reason ``erases``);
    its handles join the erased set. No signature is judged here: that is ``verify_journal``'s."""
    body, end = line[:-1], state.offset + len(line)
    if not body.strip():
        anchor = state.anchor.copy()
        anchor.update(line)
        return state._replace(offset=end, anchor=anchor)
    reason = None
    try:
        envelope = admitted_loads(body)
        stated = admitted_loads(unb64(envelope["payload"])) if isinstance(envelope, dict) else None
        predicate = stated.get("predicate") if isinstance(stated, dict) else None
        if not isinstance(predicate, dict):
            raise ValueError("record_statement_malformed")
    except (ValueError, KeyError, TypeError) as exc:
        raise JournalLineUnreadable(state.offset, state.seq + 1, "parse", len(line), _line_hash(body)) from exc
    if not (exact_int(predicate.get("seq")) and predicate["seq"] == state.seq + 1):
        reason = "seq"
    elif type(predicate.get("prev")) is not str or predicate["prev"] != state.head:
        reason = "prev"
    elif sealed.ERASES in predicate and sealed.erases_refusal(predicate[sealed.ERASES], isinstance(stated, dict) and _checked(
            stated.get("predicateType")), state.erased) is not None:  # fmt: skip
        reason = "erases"
    if reason is not None:
        raise JournalLineUnreadable(state.offset, state.seq + 1, reason, len(line), _line_hash(body))
    erased = state.erased
    if sealed.ERASES in predicate:
        erased = {**erased, **dict.fromkeys(predicate[sealed.ERASES]["handles"], state.seq + 1)}
    at = _at_ns(predicate.get("at"))
    return _Cache(end, state.seq + 1, _line_hash(body), state.offset, hashlib.sha256(line),
                  state.last_at if at is None else max(state.last_at, at), erased)


def _admissible(predicate_type: str, subject_name: str, subject_digest: str, predicate: Mapping[str, Any]) -> None:
    """Refuse, before any lock or file is opened, a statement whose line no reader would admit: it is serialised as
    ``Journal._line`` serialises it, with ``at``, ``prev`` and ``seq`` in their written form."""
    body = statement(subject_name, subject_digest, predicate_type,
                     {**dict(predicate), "at": _AT_FORM, "prev": GENESIS, "seq": 1})
    try:
        payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    except (TypeError, ValueError) as exc:
        raise JournalAppendInadmissible(f"not_json:{type(exc).__name__}") from exc
    try:
        admitted_loads(payload)
    except ValueError as exc:
        raise JournalAppendInadmissible(str(exc)) from exc


def _expectation(expect_head: int | str | None) -> int | str | None:
    """``expect_head`` as ``Journal.append`` reads it: a line digest (64 lower-case hex), a ``seq`` (an int >= 0, never a
    bool), or None for no precondition. Anything else is the caller's mistake (``journal_expect_head_invalid``, a
    ``ValueError`` for a str of the wrong form, a ``TypeError`` otherwise, never ``JournalHeadMismatch``), refused before
    the lock file is opened, so a refused expectation creates neither the journal file nor its lock file."""
    if expect_head is None:
        return None
    if type(expect_head) is str:
        if len(expect_head) != 64 or any(c not in "0123456789abcdef" for c in expect_head):
            raise ValueError("journal_expect_head_invalid: a line digest is 64 lower-case hex characters")
        return expect_head
    if type(expect_head) is not int or expect_head < 0:  # exact types: a subclass's own __eq__ could pass a stale head
        raise TypeError("journal_expect_head_invalid: expect_head is a line digest (str) or a seq (int >= 0)")
    return expect_head


def _hold(expected: int | str | None, head: JournalHead) -> None:
    """Refuse an append whose expectation the head does not meet: a digest is compared with the head's digest, a seq
    with its seq."""
    if expected is not None and expected != (head.digest if isinstance(expected, str) else head.seq):
        raise JournalHeadMismatch(expected, head)


class Journal:
    """Append-only signed journal in ``directory``.

    Appends are serialised by a file lock and fsynced, so a record that returned is on disk before the
    caller acts on it. The head (line count, last hash, byte offset) is cached per instance and
    refreshed only from bytes other writers appended since: an append costs the same at line one
    million as at line one. Concurrent appenders in one process share fsyncs (group commit): a writer
    whose bytes an earlier fsync already covered does not fsync again.
    """

    def __init__(self, directory: str | os.PathLike[str], signer: Any, *, clock: Clock, run: str | None = None,
                 subject_keys: SubjectKeys | None = None) -> None:
        self.directory = Path(directory)
        if isinstance(subject_keys, FileSubjectKeys) and subject_keys.path.resolve().is_relative_to(
                self.directory.resolve()):  # fmt: skip
            # a journal directory is what is copied and committed whole: a key in it is never destroyed
            raise ValueError("subject_keys_inside_journal: a file key store lives outside the journal directory")
        self.subject_keys = subject_keys
        self.run = run
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / JOURNAL_FILE
        self.signer = signer
        self.clock = clock
        self._cache = _EMPTY
        self._stamped = 0
        self._synced = 0
        self._sync_lock = threading.Lock()
        self._certify(signer)

    def _certify(self, signer: Any) -> None:
        """Record a delegated session key's certificate before the key signs its first line."""
        certificate = getattr(signer, "certificate", None)
        if certificate is None:
            return
        body = certificate.get("body") if isinstance(certificate, Mapping) else None
        if not isinstance(body, Mapping) or body.get("hierarchy") != "record":
            # every reader refuses a line signed by a key certified for another hierarchy (authority.SessionKeys), so
            # such a key never writes one
            raise SigningError("a journal is signed by a record session key: the certificate names another hierarchy")
        keys = self.directory / KEYS_FILE
        line = json.dumps(certificate, sort_keys=True, separators=(",", ":"))
        _jcs(line.encode("utf-8", "surrogatepass"), i_json=True)  # write no certificate line the reader refuses
        lock = self.directory / (JOURNAL_FILE + ".lock")
        with lock.open("w") as guard:
            fcntl.flock(guard, fcntl.LOCK_EX)
            present = _whole_lines(keys)[0]
            if line.encode() in present:
                return
            fresh = not keys.exists()
            fd = os.open(keys, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                _cut_torn_tail(fd, sum(len(row) + 1 for row in present))
                write_all(fd, line.encode() + b"\n")
                os.fsync(fd)
            finally:
                os.close(fd)
            if fresh:
                fsync_directory(self.directory)

    def rotate(self, signer: Any) -> None:
        """Sign later lines with ``signer`` (a fresh delegated session key, typically)."""
        self._certify(signer)
        self.signer = signer

    def _lock(self) -> Any:
        # "a", never "w": O_TRUNC dirties the lock file's inode on every append, and the journal fsync
        # then commits that metadata too (measured on ext4 burst boxes as part of the p95 cost).
        guard = (self.directory / (JOURNAL_FILE + ".lock")).open("a")
        try:
            fcntl.flock(guard, fcntl.LOCK_EX)
        except BaseException:
            guard.close()
            raise
        return guard

    def _refresh(self) -> tuple[_Cache, bytes | None]:
        """Bring the cache up to the file's last whole line, under the journal's lock, reading only the new bytes and
        the head line, and return it with the torn tail after it (None when the file ends in a line feed).

        Each whole line is admitted (``_admit``) before the cache moves past it, and the cache is assigned once per
        admitted line, so a refused line raises ``JournalLineUnreadable`` with the cache at the end of the line before
        it, and every later refresh reads that line again. A file shorter than the cache's offset, or whose bytes from
        the head line to the offset changed, was replaced or cut: it is read again from byte 0, as a fresh instance
        reads it. A rewrite of bytes before the head line that keeps its length is not seen here; the signed
        checkpoint exposes it."""
        try:
            fh = self.path.open("rb")
        except FileNotFoundError:
            self._reset()
            return _EMPTY, None
        with fh:
            state = self._cache
            size = os.fstat(fh.fileno()).st_size
            if state.offset:
                fh.seek(state.anchor_start)
                if size < state.offset or hashlib.sha256(
                        fh.read(state.offset - state.anchor_start)).digest() != state.anchor.digest():  # fmt: skip
                    self._reset()
                    state = _EMPTY
            fh.seek(state.offset)
            for line in fh:
                if not line.endswith(b"\n"):
                    return state, line  # a torn tail from a crashed writer is not a line; append removes it
                self._cache = state = _admit(line, state)
        return state, None

    def _reset(self) -> None:
        """Forget the cache and the durability mark with it: the bytes the mark vouched for are no longer the file's."""
        with self._sync_lock:
            self._cache = _EMPTY
            self._synced = 0

    def head(self) -> JournalHead:
        """The journal's head as of now, read under the journal's lock from the whole lines on disk (a torn tail a
        crashed writer left is not a line). Pass its ``digest`` (or its ``seq``) as ``append(..., expect_head=)`` to
        append only if no line was added since. A whole line that does not continue the chain raises
        ``JournalLineUnreadable``, on this call and every later one until the bytes are resolved."""
        with self._lock():
            state, _ = self._refresh()
        return JournalHead(state.seq, state.head)

    def _stamp(self, state: _Cache) -> str:
        """Now, held at the latest ``at`` already in the file and at the latest this instance stamped (call after a
        refresh).

        The held ``at`` orders the chain and dates nothing about a possession proof: the lock, fsync, another writer's
        clock or a wall-clock step can move it any distance from the check that admitted the proof. So no offline reader
        judges a proof that names its profile against it: such a record carries ``checked``, the clock its online check
        read (``possession.admit_window``, ``authority._iat_problem``), and the replay memory reads no clock at all
        (``possession.duplicate_proofs``). The one exception is the earlier DPoP form, which carries no ``checked``: it
        is refused only when its ``iat`` lies more than the skew after this ``at`` (``authority._iat_problem``)."""
        self._stamped = max(self.clock.now(), state.last_at, self._stamped)
        return timestamp(self._stamped)

    def _sync(self, fd: int, end: int) -> None:
        with self._sync_lock:
            if self._synced >= end:
                return
            os.fsync(fd)
            self._synced = end

    def append(self, predicate_type: str, subject_name: str, subject_digest: str,
               predicate: Mapping[str, Any], *, expect_head: int | str | None = None) -> dict[str, Any]:
        """Sign and append one statement; returns the envelope written, durable on return.

        ``expect_head`` makes the append conditional: a line digest (``JournalHead.digest``) or a ``seq``
        (``JournalHead.seq``) the journal's head must equal. It is compared under the journal's lock, after the head is
        refreshed from the file, so of several writers in any number of processes that expect one head exactly one
        appends; every other gets ``JournalHeadMismatch`` naming the head it found, and nothing of its own is written.
        The digest pins the head exactly; a ``seq`` pins only the line count. When the expectation holds, the new
        line's ``prev`` is that head. A torn tail a crashed writer left is removed first (the signed torn-tail line,
        as on every append), which moves the head, so a conditional append that finds one is refused with the new
        head and the caller retries against it. A statement no reader would admit is refused before the lock file is
        opened (``JournalAppendInadmissible``); a whole line in the file that does not continue the chain is refused
        under the lock before anything is cut or written (``JournalLineUnreadable``)."""
        expected = _expectation(expect_head)
        body, docs = self._check_call(predicate_type, predicate)
        _admissible(predicate_type, subject_name, subject_digest, body)
        with self._lock() as guard:
            return self._append_locked(guard, predicate_type, subject_name, subject_digest, body, docs, expected)

    def _append_locked(self, guard: Any, predicate_type: str, subject_name: str, subject_digest: str,
                       body: Mapping[str, Any], docs: list[tuple[str, Any]], expected: int | str | None,
                       check: Callable[[int], None] | None = None, erasing: tuple[str, ...] = ()) -> dict[str, Any]:
        """The body of an append, under the lock ``guard`` holds: refresh (an unreadable line refuses first), the
        caller's ``check`` of the refreshed seq, the expectation, the handles an erase names (``erasing``), the sealed
        values opened, the torn-tail cut, then the line, admitted by the rule every reader applies before it is
        written. An erase line is fsynced before the lock is released (no group commit): the commit point."""
        state, torn = self._refresh()
        if check is not None:
            check(state.seq)
        cut = None if torn is None else self._torn_tail_line(state, torn)
        mid = state if cut is None else cut[1]

        def judge() -> None:
            _hold(expected, JournalHead(mid.seq, mid.head))
            self._erasable(erasing, mid)
            self._open_values(docs, mid, erasing)

        if cut is None:
            judge()  # refused before the file is opened: nothing written
        fresh = not self.path.exists()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            if cut is not None:
                try:
                    judge()
                except (JournalHeadMismatch, SealedValueRefused, ErasureRefused):
                    self._cut_torn_tail(fd, state, *cut)  # the torn tail leaves the file on every append, refused or not
                    raise
            envelope, line = self._line(predicate_type, subject_name, subject_digest, body, mid)
            after = _admitted_own(line, mid)  # judged before anything, the torn-tail cut included, is written
            if erasing and _signed_erase(line, *self._writer_keys()) != set(erasing):
                raise ErasureRefused("erase_unverified")  # no key is destroyed for a line its own reader refuses
            if cut is not None:
                self._cut_torn_tail(fd, state, *cut)
            write_all(fd, line)  # a short write raises before the cache moves: the half line is a torn tail
            self._cache = after
            if not erasing:
                fcntl.flock(guard, fcntl.LOCK_UN)  # order is fixed; durability may be shared
            self._sync(fd, after.offset)
        finally:
            os.close(fd)
        if fresh:
            fsync_directory(self.directory)  # the file this call created is durable by name before anything acts on it
        return envelope

    def erase(self, predicate_type: str, subject_name: str, subject_digest: str, predicate: Mapping[str, Any],
              handles: Any, *, expect_head: int | str | None = None) -> Erasure:
        """Append the caller's signed statement as an erase line naming ``handles``, then destroy their keys.

        The line carries the reserved member ``erases = {"handles": [sorted], "keyStore": provenance}``. Refused before
        the lock file is opened, in this order: ``expect_head`` (``journal_expect_head_invalid``), a reserved member,
        ``handles`` that are not an exact list or tuple of one or more distinct handles, each an exact str
        (``ErasureRefused`` ``handles_malformed``), a type verify_journal re-checks in clear (``checked_type``), the
        sealed values the predicate carries (as ``append``), no key store (``subject_keys_absent``), a line no reader
        admits (``journal_append_inadmissible``). Under the lock: an unreadable line (``journal_line_unreadable``), the
        torn-tail cut and the head (``JournalHeadMismatch``), a handle an admitted line erased
        (``subject_already_erased``), each key the store does not answer present (its answer, in sorted order), then the
        predicate's values, one under a handle this call erases meeting ``subject_erased``. The line is written and
        fsynced before the lock is released: the commit point. Each key is then destroyed in sorted order; a failure
        is recorded in ``incomplete``, never raised, and ``finish_erasures`` destroys it later. A value under these
        handles is refused from the commit point on, whether or not its key is destroyed yet."""
        expected = _expectation(expect_head)

        def shape() -> None:
            if (type(handles) not in (list, tuple) or not handles or not all(sealed.is_handle(h) for h in handles)
                    or len(set(handles)) != len(handles)):  # fmt: skip
                raise ErasureRefused("handles_malformed")
            if _checked(predicate_type):
                raise ErasureRefused("checked_type")

        body, docs = self._check_call(predicate_type, predicate, shape)
        keys = self.subject_keys
        if keys is None:
            raise ErasureRefused("subject_keys_absent")
        erasing = tuple(sorted(handles))
        body[sealed.ERASES] = {"handles": list(erasing), sealed.ERASES_STORE: dict(keys.provenance)}
        _admissible(predicate_type, subject_name, subject_digest, body)
        with self._lock() as guard:
            envelope = self._append_locked(guard, predicate_type, subject_name, subject_digest, body, docs, expected,
                                           erasing=erasing)  # fmt: skip
            line = self._cache.seq  # the erase line's: the cache is set to it under the lock
            self._durable()  # an OSError here destroys nothing
            destroyed, incomplete = self._destroy(list(erasing))
        return Erasure(envelope, line, destroyed, incomplete, [])

    def finish_erasures(self) -> Erasure:
        """The roll-forward after a crash or a failed destroy: under the lock, after the refresh, destroy every key an
        erases member of an admitted line names that the store answers present, once that line's signature verifies
        under the journal's writer key (``_writer_keys``); every line is judged before the first key is destroyed. A
        line that does not verify destroys nothing and is reported in ``refused`` (``erase_unverified``). The keys of a
        line are destroyed on this call or any later call while the signer's root is the same root that signed the
        line; a later call under another root (after ``rotate``) refuses it and destroys nothing. A key the
        store answers destroyed is skipped, and an unknown or unavailable answer is recorded in ``incomplete``. When
        the refresh meets a line it cannot admit, the keys of the lines before it are destroyed first, then
        ``JournalLineUnreadable`` is raised carrying that ``Erasure`` as ``erasure``; a key named only by the refused
        line is never destroyed. Append and erase never call this: the writer does."""
        keys = self.subject_keys
        if keys is None:
            raise ErasureRefused("subject_keys_absent")
        refused: JournalLineUnreadable | None = None
        with self._lock():
            try:
                state, _ = self._refresh()
            except JournalLineUnreadable as exc:
                state, refused = self._cache, exc
            pending: dict[int, list[str]] = {}
            unanswered = []
            for h in sorted(state.erased):
                answer = sealed.read_key(keys, h)
                if isinstance(answer, bytes):
                    pending.setdefault(state.erased[h], []).append(h)
                elif answer != sealed.DESTROYED:
                    unanswered.append((h, answer))
            signed, refusals = [], []
            if pending:
                lines = _written_lines(self.path)
                writer = self._writer_keys()
                floor = _latest_before(lines, max(pending))
                for seq, handles in sorted(pending.items()):
                    line = lines[seq - 1] if seq <= len(lines) else b""
                    named, at = _signed_erase(line, *writer), _line_at(line)
                    if named is None or not named.issuperset(handles) or at is None or at < floor[seq - 1]:
                        refusals.append((seq, "erase_unverified"))
                    else:
                        signed.extend(handles)
            if signed:
                self._durable()  # an OSError here destroys nothing
            destroyed, incomplete = self._destroy(sorted(signed))
        done = Erasure(None, None, destroyed, sorted([*incomplete, *unanswered]), refusals)
        if refused is not None:
            refused.erasure = done
            raise refused
        return done

    def _destroy(self, handles: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
        """Destroy each key in order, after the commit point: a failure is recorded with its reason, never raised."""
        destroyed: list[str] = []
        incomplete: list[tuple[str, str]] = []
        for h in handles:
            try:
                self.subject_keys.destroy(h)  # type: ignore[union-attr]
            except Exception as exc:  # noqa: BLE001 - after the commit point nothing raises; finish_erasures retries
                unknown = isinstance(exc, sealed.SubjectKeyError) and exc.reason == sealed.UNKNOWN
                incomplete.append((h, sealed.UNKNOWN if unknown else sealed.UNAVAILABLE))
                continue
            destroyed.append(h)
        return destroyed, incomplete

    def _durable(self) -> None:
        """Before any key is destroyed: fsync the journal file and then its directory, whoever wrote the line and
        whether or not a call of this object created the file, so the erase line a destroy rests on is on disk."""
        fd = os.open(self.path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_directory(self.directory)

    def _writer_keys(self) -> tuple[list[Any], dict[str, Delegation]]:
        """The journal's writer key, under which an erase line must verify before any key it names is destroyed: the
        root of the current signer (the root that certified a delegated session key, else the signer's own key), and
        the record session keys that root certified in this journal's key file (the rule verify_journal reads), so a
        restarted writer with a fresh session key under the same root finishes its own erase. A signer that names no
        public key gives no key: nothing verifies."""
        root: Any = getattr(self.signer, "root", None) if getattr(self.signer, "certificate", None) is not None \
            else self.signer
        public = getattr(root, "public", None)
        if public is None:
            return [], {}
        roots = [public]
        return roots, _delegations(self.directory, roots, [])

    def _erasable(self, erasing: tuple[str, ...], state: _Cache) -> None:
        """Under the lock: no handle an admitted line erased, and each key the store answers present, read in order."""
        for h in erasing:
            if h in state.erased:
                raise ErasureRefused("subject_already_erased", h)
        for h in erasing:
            key = sealed.read_key(self.subject_keys, h)  # type: ignore[arg-type]
            if not isinstance(key, bytes):
                raise ErasureRefused(key, h)

    def _check_call(self, predicate_type: str, predicate: Mapping[str, Any],
                    shape: Callable[[], None] | None = None) -> tuple[dict[str, Any], list[tuple[str, Any]]]:  # fmt: skip
        """The checks of a call that need no key, before the lock file is opened, in this order: a member the journal
        writes (``journal_predicate_reserved_member``), the erase's own ``shape`` check, a sealed value in a type
        verify_journal re-checks in clear
        (``checked_type``), each value's place and its members as given, an object that claims the sealed form outside
        a value (``undeclared``) and values with no key store (``subject_keys_absent``). Returns the predicate as
        written, with ``sealedValues``, and each value's JSON object by pointer."""
        tree, placed, undeclared = sealed.place(predicate)  # every member name exactly str, else value_shape
        if isinstance(tree, sealed.SealedValue):
            raise SealedValueRefused("pointer_malformed", "")  # a value as the whole predicate would sit at the root
        for name in sealed.RESERVED:
            if name in tree:  # read on the copy that is written, never on the caller's own object
                raise ValueError(f"journal_predicate_reserved_member: {name}")
        if shape is not None:
            shape()
        if placed and _checked(predicate_type):
            raise SealedValueRefused("checked_type")
        for where, value in placed:
            if where.split("/")[1] in sealed.JOURNAL_MEMBERS:  # members the journal sets over the caller's
                raise SealedValueRefused("pointer_malformed", where)
            try:
                sealed.check_value(value.members())  # judged as given: a JSON round trip would launder a type
            except SealedValueRefused as exc:
                raise SealedValueRefused(exc.reason, where) from None
        if undeclared:
            raise SealedValueRefused("undeclared", undeclared[0])
        if placed and self.subject_keys is None:
            raise SealedValueRefused("subject_keys_absent")
        body: dict[str, Any] = sealed.written(tree)
        docs = [(where, sealed.resolve(body, where)[1]) for where, _ in placed]
        for _, doc in docs:
            sealed.check_value(doc)  # the bytes written are the bytes judged
        if docs:
            body[sealed.SEALED_VALUES] = [where for where, _ in docs]
        return body, docs

    def _open_values(self, docs: list[tuple[str, Any]], state: _Cache, erasing: tuple[str, ...] = ()) -> None:
        """Under the lock, after the refresh: a value under a handle an admitted line or this call erases
        (``subject_erased``, before any key is read), then for each value each handle's key and the value opened."""
        for where, doc in docs:
            if any(h in state.erased or h in erasing for h in doc["handles"].values()):
                raise SealedValueRefused("subject_erased", where)
        for where, doc in docs:
            keys = {}
            for role in sorted(doc["handles"]):
                key = sealed.read_key(self.subject_keys, doc["handles"][role])  # type: ignore[arg-type]
                if not isinstance(key, bytes):
                    raise SealedValueRefused(key, where)
                keys[role] = key
            try:
                opened = sealed.open_value(doc, keys)
            except EnvelopeError as exc:
                raise SealedValueRefused(f"open:{exc.code}", where) from None
            if opened.erased or opened.missing:
                raise SealedValueRefused("open_incomplete", where)

    def _line(self, predicate_type: str, subject_name: str, subject_digest: str, predicate: Mapping[str, Any],
              state: _Cache) -> tuple[dict[str, Any], bytes]:
        body = statement(subject_name, subject_digest, predicate_type,
                         {**dict(predicate), "at": self._stamp(state), "prev": state.head, "seq": state.seq + 1})
        payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        envelope = sign_envelope(self.signer, payload)
        return envelope, json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode() + b"\n"

    def _torn_tail_line(self, state: _Cache, torn: bytes) -> tuple[bytes, _Cache]:
        """The signed line that records the torn bytes a crashed writer left, and the cache after it. Built only after
        a refresh admitted every whole line, so the cut it goes with is never below the end of the last whole line."""
        digest = hashlib.sha256(torn).hexdigest()
        _, line = self._line(TORN_TAIL_TYPE, JOURNAL_SUBJECT, digest,
                             {"afterSeq": state.seq, "bytes": len(torn), "tornSha256": digest}, state)
        return line, _admitted_own(line, state)

    def _cut_torn_tail(self, fd: int, state: _Cache, line: bytes, after: _Cache) -> None:
        """Cut the torn bytes back to the end of the last whole line and append the line that says so, durable before
        the caller's line: a torn tail leaves the file only with a statement of its length and digest."""
        os.ftruncate(fd, state.offset)
        os.fsync(fd)
        write_all(fd, line)
        os.fsync(fd)
        self._synced = max(self._synced, after.offset)
        self._cache = after

    def gap(self, *, dropped: int, after_seq: int, reason: str) -> dict[str, Any]:
        """Append the signed statement that ``dropped`` records the producer made never reached the journal, lost
        after line ``after_seq``. The producer states the loss it knows of; the journal never infers one. ``after_seq``
        is judged under the lock against the head read there."""
        if (isinstance(dropped, bool) or not isinstance(dropped, int) or dropped < 1
                or isinstance(after_seq, bool) or not isinstance(after_seq, int) or after_seq < 0
                or not is_utf8_text(reason) or not reason):  # fmt: skip
            raise ValueError(_GAP_INVALID)
        digest = hashlib.sha256(reason.encode()).hexdigest()
        predicate = {"afterSeq": after_seq, "dropped": dropped, "reason": reason}
        body, docs = self._check_call(GAP_TYPE, predicate)
        _admissible(GAP_TYPE, JOURNAL_SUBJECT, digest, body)

        def within(seq: int) -> None:
            if after_seq > seq:
                raise ValueError(_GAP_INVALID)

        with self._lock() as guard:
            return self._append_locked(guard, GAP_TYPE, JOURNAL_SUBJECT, digest, body, docs, None, within)

    def statements(self) -> list[dict[str, Any]]:
        """The statements of every whole line; a torn tail from a writer killed mid-append is not one."""
        return [_payload(admitted_loads(line)) for line in _written_lines(self.path)]

    def checkpoint(self) -> dict[str, Any]:
        """A signed statement of the line count and head, read under the journal's lock, for an outsider to pin."""
        with self._lock():
            state, _ = self._refresh()
            at = self._stamp(state)
        predicate = {"at": at, "count": state.seq, "head": state.head,
                     "keyProvenance": dict(getattr(self.signer, "provenance", {"backend": "unstated"}))}
        if self.run is not None:
            predicate["run"] = self.run
        body = statement(JOURNAL_SUBJECT, state.head, CHECKPOINT_TYPE, predicate)
        payload = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        _jcs(payload, i_json=True)  # sign no checkpoint the reader refuses (a noncharacter in run)
        return sign_envelope(self.signer, payload)


_GAP_INVALID = "journal_gap_invalid: dropped >= 1, 0 <= afterSeq <= the last line, a reason"


def _line_at(line: bytes) -> int | None:
    """The ``at`` a whole line states, in ns, or None when it states none that reads."""
    try:
        return _at_ns(admitted_loads(unb64(admitted_loads(line)["payload"]))["predicate"]["at"])
    except Exception:  # noqa: BLE001 - any bytes may stand at an admitted seq
        return None


def _latest_before(lines: list[bytes], count: int) -> list[int]:
    """For each of the first ``count`` lines, the latest ``at`` of the lines before it (0 for the first). An erase
    line stamped earlier was not stamped by an honest writer (``_stamp`` never goes back): its signer chose its own
    time, so the window that time falls in proves nothing, and the line destroys no key (``erase_unverified``)."""
    floor, latest = [], 0
    for line in lines[:count]:
        floor.append(latest)
        latest = max(latest, _line_at(line) or 0)
    return floor


def _signed_erase(line: bytes, roots: list[Any], delegations: Mapping[str, Delegation]) -> set[str] | None:
    """The handles the erases member of ``line`` names when its signature verifies under ``roots`` or a session key
    they certified whose window covers the line's ``at``; None otherwise. Read from the verified payload only."""
    try:
        payload, signer_id = open_envelope(admitted_loads(line), [*roots, *(d.session for d in delegations.values())])
        predicate = admitted_loads(payload)["predicate"]
        delegation = delegations.get(signer_id)
        if delegation is not None and not delegation.covers(predicate["at"]):
            return None
        return set(predicate[sealed.ERASES]["handles"])
    except Exception:  # noqa: BLE001 - any bytes may stand at an admitted seq: what does not verify names nothing
        return None


def _admitted_own(line: bytes, state: _Cache) -> _Cache:
    """The cache after a line this writer built, by the rule every reader folds; a line it would refuse is not written
    (the envelope can grow past the reader's byte limit after the statement passed it)."""
    try:
        return _admit(line, state)
    except JournalLineUnreadable as exc:
        cause = exc.__cause__
        raise JournalAppendInadmissible(str(cause) if cause is not None else exc.reason) from exc


def _keys(public_pems: Iterable[bytes]) -> list[Any]:
    keys = [load_public(pem) for pem in public_pems]
    if not keys:
        raise ValueError("verify_journal needs at least one trusted public key")
    return keys


def _delegations(directory: Path, roots: list[Any], failures: list[str]) -> dict[str, Delegation]:
    """The record session keys a pinned root certified (``authority.SessionKeys``, the rule ``check_signed_record``
    reads too); a certificate that rule refuses is a failure."""
    keys = SessionKeys(roots)
    for n, line in enumerate(_whole_lines(directory / KEYS_FILE)[0], 1):
        if not line.strip():
            continue
        try:
            keys.add(admitted_loads(line))
        except (ValueError, TypeError) as exc:
            failures.append(f"keys_line_{n}:session_key_delegation_invalid:{exc}")
    return keys.found


NO_APPROVAL_REQUIRED = "no_approval_required"
#: A fresh permit for a call whose earlier permit was used, issued only after the effect owner gave a
#: final "absent" answer, which the record carries (``context.reconciliation``); valid only when an
#: earlier allow for the same permit exists (checked below).
RECONCILED_RETRY = "reconciled_absent_retry"
#: A fresh permit for a call whose earlier permit never led to an effect the journal cannot account
#: for: no intent was journalled since the last permit (intent is fsynced before the call leaves, so
#: the call never left), or the last effect record for the permit settled ``not_run``.
NOT_RUN_RETRY = "not_run_retry"
RETRY_REASONS = (RECONCILED_RETRY, NOT_RUN_RETRY)


#: What an authorize record's approvals give its principals: (nameable, counted). ``nameable`` is who an approver
#: principal may name, None when no approval admitted the call; ``counted`` is who the approval counted, every one of
#: whom strict names. An allow's two are one set; a deny counts nobody, so its ``counted`` is empty.
Approvers = tuple[set[str] | None, set[str] | None]


def _same(counted: set[str] | None) -> Approvers:
    return counted, counted


def _check_approval(pred: dict[str, Any], problems: list[str], where: str, trust: Trust | None) -> Approvers:
    """Check the approvals an authorize record rests on, and return (nameable, counted). For an allow both are the
    approvers it COUNTS: those whose binding the reader allowed and whose signature verified under the pinned
    policy, or the approving voters of a quorum that held. For a deny, nameable is every approver whose binding it
    carries and counted is empty: a deny counts nobody, so strict does not need each of them named. (None, None)
    when no approval admitted the call (no approval, or none that holds)."""
    if pred.get("decision") == "allow":
        before = len(problems)
        if check_authority(pred, trust, problems, where):
            return _same((_vote_signers(pred) or None) if len(problems) == before else None)
    bindings = pred.get("approvalBindings") or []
    if not bindings:
        # An allow with no approval is accepted only as the authority's signed statement that its
        # policy required none for this call; verify_journal counts these apart (policyAllows).
        if pred.get("decision") == "allow" and pred.get("reason") not in (NO_APPROVAL_REQUIRED, *RETRY_REASONS):
            problems.append(f"{where}:allow_without_approval_binding")
        return None, None
    reader_allowed: set[str] = set()
    for n, embedded in enumerate(bindings):
        payload = unb64(embedded["payloadB64"])  # core.unb64, as the TypeScript reader reads it
        if hashlib.sha256(payload).hexdigest() != pred.get("argsSha256"):
            problems.append(f"{where}:binding_{n}:approval_payload_is_not_the_call_arguments")
        verdict = judge_approval_binding(embedded["record"], payload)
        if verdict["decision"] == "allow":
            reader_allowed.add(str(embedded["record"].get("approval", {}).get("approver")))
        elif pred.get("decision") == "deny" and verdict["reason"] != pred.get("reason") and len(bindings) == 1:
            problems.append(f"{where}:deny_reason_mismatch:{pred.get('reason')}:{verdict['reason']}")
    if pred.get("decision") != "allow":
        # A deny counts nobody; its approver principal may name any approver whose binding it carries.
        return {str((b.get("record") or {}).get("approval", {}).get("approver")) for b in bindings}, set()
    # The M of N is re-counted under the quorum policy the AUDITOR pinned: the approver keys and the
    # threshold come from Trust, never from the record the authority wrote.
    if trust is None:
        problems.append(f"{where}:authority_trust_not_pinned:approval")
        return None, None
    policy = trust.quorum_policies.get(str(pred.get("approvalPolicyId")))
    if policy is None:
        problems.append(f"{where}:approval_policy_not_pinned")
        return None, None
    if pred.get("threshold") != policy["threshold"]:
        problems.append(f"{where}:threshold_not_pinned:{pred.get('threshold')}:{policy['threshold']}")
    signed, sig_problems = count_bindings(policy, bindings, str(pred.get("at")), trust.key_revoked,
                                          oidc_pins=trust.identity_issuers)
    problems.extend(f"{where}:{p}" for p in sig_problems)
    counted = signed & reader_allowed
    if len(counted) < policy["threshold"]:
        problems.append(f"{where}:approvals_below_threshold:{len(counted)}:{policy['threshold']}")
    return _same(counted or None)


def _check_effect(pred: dict[str, Any], problems: list[str], where: str) -> str | None:
    record = pred.get("uncertainEffect")
    if not record:
        problems.append(f"{where}:effect_without_uncertain_effect_record")
        return None
    verdict = judge_uncertain_effect(record)
    if verdict["decision"] != "supported":
        problems.append(f"{where}:uncertain_effect_not_supported:{verdict['decision']}:{verdict['reason']}")
    if record.get("operation", {}).get("argsDigest") != "sha256:" + str(pred.get("argsSha256")):
        problems.append(f"{where}:effect_args_differ_from_call")
    if pred.get("outcome") != verdict.get("reported_outcome"):
        problems.append(f"{where}:outcome_field_differs_from_record")
    return verdict.get("reported_outcome")


def _vote_signers(pred: dict[str, Any]) -> set[str]:
    """The approving voters of the quorum an allow's authority carries (a deputy votes on behalf of its delegator).
    Called only once that quorum held, and a quorum with an invalid vote does not hold, so each was counted."""
    quorum = (pred.get("authority") or {}).get("quorum") or (pred.get("authority") or {})
    votes = quorum.get("votes")
    return {str(v.get("body", {}).get("onBehalfOf", v.get("body", {}).get("approver")))
            for v in (votes if isinstance(votes, list) else [])  # the votes are a list; any other value holds none
            if isinstance(v, dict) and v.get("body", {}).get("decision") == "approve"}


def _authority_chain(pred: Mapping[str, Any]) -> list[Any] | None:
    evidence = pred.get("authority")
    if isinstance(evidence, Mapping) and isinstance(evidence.get("chain"), list):
        return list(evidence["chain"])
    return None


def _standing_grants(pred: Mapping[str, Any], trust: Trust,
                     seen: Mapping[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:  # fmt: skip
    """Every grant body an autonomous block may name: from chains the auditor pins, the record's own authority chain
    and the authority chains of earlier lines of this journal (``seen``), each verified against the pinned grant
    roots first. Nothing the record says selects a key."""
    chains = [list(c) for c in trust.standing_grants]
    own = _authority_chain(pred)
    if own is not None:
        chains.append(own)
    found: dict[str, dict[str, Any]] = dict(seen)
    for chain in chains:
        found.update(chain_digests(chain, set(trust.grant_root_key_ids)))
    return found


def _standing_problems(pred: Mapping[str, Any], block: Mapping[str, Any]) -> list[str]:
    """An autonomous call runs on the standing grant its block names, and the record shows it: an allow rests on that
    grant (a grant allow whose leaf it is, so the reader re-runs the call under it), judged in the block's own agent
    and session; every intent and effect names that grant. A refusal may name any tool: the grant admitted nothing."""
    named = block["standingGrant"]
    phase = pred.get("phase")
    if phase in ("intent", "effect"):
        return [] if pred.get("grantDigest") == named else ["principals_standing_grant_not_the_authority"]
    if phase != "authorize" or pred.get("decision") != "allow":
        return []
    evidence = pred.get("authority")
    chain = _authority_chain(pred)
    try:
        leaf = grant_digest(chain[-1]["body"]) if chain else None
    except (KeyError, TypeError, ValueError):
        leaf = None
    if (pred.get("reason") != GRANT_ALLOW or not isinstance(evidence, Mapping) or evidence.get("kind") != GRANT_ALLOW
            or leaf != named or pred.get("grantDigest") != named):  # fmt: skip
        return ["principals_standing_grant_not_the_authority"]
    ctx = evidence.get("ctx") or {}
    session = block["session"]
    own = {"agent": block["agent"]["clientId"], "session": session["id"]}
    if not isinstance(ctx, Mapping) or any(key in ctx and ctx[key] != value for key, value in own.items()):
        return ["principals_standing_context_not_the_block"]
    return []


def _revocation_problems(block: Mapping[str, Any], grade: str, at: str, trust: Trust) -> list[str]:
    """A record answering to a subject the auditor's revocation list revoked at or before the record's time: its
    agent (kind ``agent``, its client id), its sponsor (kind ``sponsor``) whenever the block names one, and for an
    autonomous block its standing grant. A suspended sponsor answers for nothing, with or without a person in the
    session."""
    revocations = trust.revocations
    if revocations is None:
        return []
    problems = []
    if revocations.revoked_at("agent", str(block["agent"]["clientId"]), at):
        problems.append("principals_agent_revoked")
    if "sponsor" in block:
        sponsor = block["sponsor"]
        if revocations.revoked_at("sponsor", sponsor_id(sponsor["issuer"], sponsor["subject"]), at):
            problems.append("principals_sponsor_revoked")
    if grade == "autonomous" and revocations.revoked_at("grant", str(block["standingGrant"]), at):
        problems.append("principals_standing_grant_revoked")
    return problems


def _check_identity(pred: dict[str, Any], trust: Trust | None, problems: list[str], where: str,
                    seen: dict[str, dict[str, Any]], approvers: Approvers) -> None:  # fmt: skip
    if trust is None:
        problems.append(f"{where}:principals_but_no_trust_pinned")
        return
    block = pred["principals"]
    at = str(pred.get("at"))
    autonomous = isinstance(block, dict) and bool(set(block) & set(AUTONOMOUS))
    grants = _standing_grants(pred, trust, seen) if autonomous else None
    nameable, counted = approvers
    found, grade = check_principals(block, at, trust.identity_issuers, nameable, counted=counted,
                                    sponsors=trust.agent_sponsors or None, standing_grants=grants)
    problems.extend(f"{where}:{p}" for p in found)
    if grade == "autonomous":
        problems.extend(f"{where}:{p}" for p in _standing_problems(pred, block))
    if grade is not None:
        problems.extend(f"{where}:{p}" for p in _revocation_problems(block, grade, at, trust))
    if grade is not None and trust.identity_profile == "strict" and grade not in ("strict", "autonomous"):
        problems.append(f"{where}:principals_below_strict:{strict_shortfall(block, nameable, counted)}")


def _remember_standing(pred: Mapping[str, Any], trust: Trust | None, seen: dict[str, dict[str, Any]]) -> None:
    """Keep the verified bodies of an allow's authority chain, so later intent and effect lines of the same journal
    resolve the standing grant they name without the auditor pinning it."""
    chain = _authority_chain(pred)
    if trust is not None and chain is not None and pred.get("phase") == "authorize" and pred.get("decision") == "allow":
        seen.update(chain_digests(chain, set(trust.grant_root_key_ids)))


def _check_line(i: int, line: bytes, keys: list[Any], prev: str, trust: Trust | None,
                delegations: Mapping[str, Delegation], seen: dict[str, dict[str, Any]],
                counted: dict[str | None, Approvers]) -> tuple[dict[str, Any] | None, str | None, list[str]]:  # fmt: skip
    """One line's verdict: its statement, the id of the key whose signature verified (None when none did) and its
    problems. A check that raises is a refusal of the line (``record_check_raised``), never a traceback out of the
    verifier: whoever holds a signing key writes any JSON into a record."""
    where = f"line_{i}"
    try:
        envelope = admitted_loads(line)
        payload, signer_id = open_envelope(envelope, keys)
    except (ValueError, KeyError, TypeError) as exc:
        return None, None, [f"{where}:{exc}"]
    try:
        body = admitted_loads(payload)
    except (ValueError, KeyError, TypeError) as exc:
        return None, signer_id, [f"{where}:{exc}"]
    if not isinstance(body, dict) or not isinstance(body.get("predicate", {}), dict) or (
            "predicate" not in body and same_identifier(body.get("predicateType"), TOOL_CALL_RECORD)):  # fmt: skip
        return None, signer_id, [f"{where}:record_statement_malformed"]  # a tool-call record with no predicate states nothing
    member = member_problem(body)  # a permit id or reason no reader compares alike: refused before any check reads it
    if member is not None:
        return None, signer_id, [f"{where}:{member}"]
    try:
        return body, signer_id, _line_problems(i, body, signer_id, prev, trust, delegations, seen, counted)
    except Exception as exc:  # noqa: BLE001 - fail closed: the line is refused, and the run reports it
        return body, signer_id, [f"{where}:record_check_raised:{type(exc).__name__}"]


def _line_problems(i: int, body: dict[str, Any], signer_id: str, prev: str, trust: Trust | None,
                   delegations: Mapping[str, Delegation], seen: dict[str, dict[str, Any]],
                   counted: dict[str | None, Approvers]) -> list[str]:  # fmt: skip
    where = f"line_{i}"
    pred = body.get("predicate", {})
    problems = [f"{where}:{p}" for p in signer_problems(pred, signer_id, delegations.get(signer_id), trust)]
    if pred.get("seq") != i:
        problems.append(f"{where}:seq_mismatch:{pred.get('seq')}:{i}")
    if pred.get("prev") != prev:
        problems.append(f"{where}:chain_broken")
    if same_identifier(body.get("predicateType"), TOOL_CALL_RECORD):
        # The approvals are judged first, because an approver principal may name only an approver this record
        # counts; their problems are reported after the identity's, as before.
        approval_problems: list[str] = []
        pid = pred.get("permitId")
        if pred.get("phase") == "authorize":
            approvers = _check_approval(pred, approval_problems, where, trust)
            if pred.get("decision") == "allow":
                counted.setdefault(pid, approvers)
        else:
            # An intent or effect answers to the allow its permit rests on: the approvers that allow counted.
            approvers = counted.get(pid, (None, None))
        if pred.get("principals") is not None:
            _check_identity(pred, trust, problems, where, seen, approvers)
        elif pred.get("phase") == "authorize" and trust is not None and trust.identity_profile == "strict":
            # An auditor that requires strict identity is never satisfied by a decision that omits it.
            problems.append(f"{where}:principals_missing")
        _remember_standing(pred, trust, seen)
        problems.extend(approval_problems)
        if pred.get("phase") == "effect":
            _check_effect(pred, problems, where)
    elif same_identifier(body.get("predicateType"), GAP_TYPE) or same_identifier(body.get("predicateType"),
                                                                                  TORN_TAIL_TYPE):
        problems.extend(f"{where}:{p}" for p in _loss_problems(body, i))
    elif same_identifier(body.get("predicateType"), GOVERNANCE_STEP):
        policies = trust.quorum_policies if trust else None
        revoked = trust.key_revoked if trust else None
        problems.extend(f"{where}:{p}" for p in check_step(pred, policies, str(pred.get("at")), revoked))
    return problems


def _count(value: Any, low: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= low


def _loss_problems(body: Mapping[str, Any], line: int) -> list[str]:
    """A gap or torn-tail line holds exactly its members: a count of at least one and a position before itself."""
    pred = body.get("predicate", {})
    if same_identifier(body.get("predicateType"), GAP_TYPE):
        members, code = {"afterSeq", "dropped", "reason", "at", "prev", "seq"}, "journal_gap_invalid"
        shape = _count(pred.get("dropped"), 1) and isinstance(pred.get("reason"), str) and bool(pred.get("reason"))
    else:
        members, code = {"afterSeq", "bytes", "tornSha256", "at", "prev", "seq"}, "journal_torn_tail_invalid"
        digest = pred.get("tornSha256")
        shape = (_count(pred.get("bytes"), 1) and isinstance(digest, str) and len(digest) == 64
                 and all(c in "0123456789abcdef" for c in digest))  # fmt: skip
    if set(pred) != members or not shape or not _count(pred.get("afterSeq"), 0) or pred["afterSeq"] >= line:
        return [code]
    return []


def _loss_report(bodies: list[tuple[int, dict[str, Any]]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The gap and torn-tail lines of a journal, in order, for the report."""
    gaps, torn = [], []
    for i, body in bodies:
        pred = body.get("predicate", {})
        if same_identifier(body.get("predicateType"), GAP_TYPE) and not _loss_problems(body, i):
            gaps.append({"afterSeq": pred["afterSeq"], "dropped": pred["dropped"], "line": i, "reason": pred["reason"]})
        elif same_identifier(body.get("predicateType"), TORN_TAIL_TYPE) and not _loss_problems(body, i):
            torn.append({"afterSeq": pred["afterSeq"], "bytes": pred["bytes"], "line": i})
    return gaps, torn


def _grant_charges(pred: dict[str, Any]) -> list[tuple[str, dict[str, Any] | None, Any]]:
    """(grant digest, budget, call args) for every well-formed grant in the chain an allow rests on. A malformed body
    is skipped: the allow it carries is refused already (``grant_deny``), and its budget has no members to count."""
    evidence = pred.get("authority")
    if not isinstance(evidence, Mapping) or evidence.get("kind") != "grant":
        return []
    try:
        args = call_args_of(evidence)[1]
        return [(grant_digest(g["body"]), g["body"].get("budget"), args) for g in evidence.get("chain", [])
                if body_problem(g["body"]) is None]
    except (ValueError, KeyError, TypeError):
        return []


def _budget_problems(bodies: list[tuple[int, dict[str, Any]]]) -> list[str]:
    """Re-count every grant's uses and spend across the journal, charging every ancestor."""
    problems: list[str] = []
    uses: dict[str, int] = {}
    spent: dict[str, float] = {}
    charged: set[str | None] = set()
    for i, body in bodies:
        pred = body.get("predicate", {})
        if (not same_identifier(body.get("predicateType"), TOOL_CALL_RECORD)
                or pred.get("phase") != "authorize"
                or pred.get("decision") != "allow" or pred.get("permitId") in charged):
            continue
        charges = _grant_charges(pred)
        if charges:
            charged.add(pred.get("permitId"))
        for digest, budget, args in charges:
            if not budget:
                continue
            uses[digest] = uses.get(digest, 0) + 1
            spent[digest] = spent.get(digest, 0) + spend_of(budget, args)
            if "uses" in budget and uses[digest] > budget["uses"]:
                problems.append(f"line_{i}:grant_budget_exceeded:{digest[:12]}")
            if "spend" in budget and spent[digest] > budget["spend"]["max"]:
                problems.append(f"line_{i}:grant_spend_exceeded:{digest[:12]}")
    return problems


def _retry_problem(pred: dict[str, Any], since_allow: list[str], last_effect: str | None) -> str | None:
    """Why a re-issued permit is not supported by the journal itself, or ``None`` when it is."""
    if pred.get("reason") == RECONCILED_RETRY:
        context = pred.get("context")
        answer = context.get("reconciliation") if isinstance(context, Mapping) else None
        if not isinstance(answer, Mapping) or answer.get("result") != "absent" or answer.get("final") is not True:
            return "reconciled_retry_without_final_absent_answer"
        return None
    # not_run_retry: nothing left the worker since the last permit, or the call settled not_run.
    if "intent" not in since_allow or (since_allow[-1] == "effect" and last_effect == "not_run"):
        return None
    return "not_run_retry_but_an_effect_may_have_happened"


def _party(p: Any) -> bytes:
    """One party's key: a principal (any object) is its issuer and subject, as an object, so a refreshed credential is
    the same party and a list of two strings that spell the pair is not (a member that is not an object never prints
    as an object). The key is ``value_key``: one JSON value, one key, whatever its member order or number spelling."""
    if isinstance(p, dict):
        return value_key({"issuer": p.get("issuer"), "subject": p.get("subject")})
    return value_key(p)


def _parties(block: Any) -> dict[str, bytes | tuple[bytes, ...]] | None:
    """Who a principals block names, role by role (issuer and subject). A credential may be refreshed between a
    permit's records; the parties may not change. An approver list is the multiset of its members' parties, in no
    order: sorted by key, so the verdict never depends on the order the writer listed them in, and two lists are the
    same parties exactly when each member has one equal member in the other (the TypeScript twin reads the same
    keys)."""
    if not isinstance(block, dict):
        return None
    return {role: tuple(sorted(_party(m) for m in p)) if isinstance(p, list) else _party(p)
            for role, p in block.items()}


def _cross_checks(bodies: list[tuple[int, dict[str, Any]]], skew: int) -> list[str]:
    """Run-level rules: an effect needs an earlier allow for its permit; a re-issued permit needs an
    earlier allow and the journal's own evidence that the earlier call did not take effect; a permit
    whose outcome settled (committed or unknown) gets no later effect record; an intent with no effect
    record is an open operation, reported, never read as success; an intent or effect names the same
    grant, and the same parties (issuer and subject per role), as the allow its permit rests on; grant budgets hold;
    no DPoP proof is spent by two permits inside its lifetime."""
    problems: list[str] = _budget_problems(bodies)
    tool_calls = [(i, b) for i, b in bodies if same_identifier(b.get("predicateType"), TOOL_CALL_RECORD)]
    problems.extend(f"line_{i}:{reason}" for i, reason in duplicate_proofs(tool_calls, skew=skew))
    grant_of: dict[str, Any] = {}
    parties_of: dict[str, Any] = {}  # pid -> who its first allow names, role by role
    allowed: set[str] = set()
    effects: dict[str, str | None] = {}  # pid -> outcome of its latest effect record
    since_allow: dict[str, list[str]] = {}  # pid -> phases journalled since its latest allow
    intents: dict[str, int] = {}
    for i, body in bodies:
        if not same_identifier(body.get("predicateType"), TOOL_CALL_RECORD):
            continue
        pred = body["predicate"]
        pid = pred.get("permitId")
        phase = pred.get("phase")
        later = phase in ("intent", "effect") or (phase == "authorize" and pred.get("decision") == "allow")
        if (later and pid in parties_of and pred.get("principals") is not None
                and _parties(pred["principals"]) != parties_of[pid]):  # fmt: skip
            # A credential may be refreshed between a permit's records; the parties they name may not change. A record
            # that names no parties claims none (the identity profile decides whether it must).
            problems.append(f"line_{i}:principals_differ_from_permit:{phase}")
        if phase == "authorize" and pred.get("decision") == "allow":
            if pred.get("reason") in RETRY_REASONS:
                if pid not in allowed:
                    problems.append(f"line_{i}:retry_without_earlier_permit")
                else:
                    why = _retry_problem(pred, since_allow.get(pid, []), effects.get(pid))
                    if why is not None:
                        problems.append(f"line_{i}:{why}")
            allowed.add(pid)
            since_allow[pid] = []
            grant_of.setdefault(pid, pred.get("grantDigest"))
            parties_of.setdefault(pid, _parties(pred.get("principals")))
        elif phase in ("intent", "effect") and pid in grant_of and pred.get("grantDigest") != grant_of[pid]:
            problems.append(f"line_{i}:grant_differs_from_permit:{phase}")
        if phase == "intent":
            if pid not in allowed:
                problems.append(f"line_{i}:intent_without_permit")
            intents.setdefault(pid, i)
            since_allow.setdefault(pid, []).append("intent")
        elif phase == "effect":
            if pid not in allowed:
                problems.append(f"line_{i}:effect_without_permit")
            if effects.get(pid) in ("committed", "unknown"):
                problems.append(f"line_{i}:effect_record_after_settled_outcome")
            effects[pid] = pred.get("outcome")
            since_allow.setdefault(pid, []).append("effect")
    for pid, i in intents.items():
        if pid not in effects:
            problems.append(f"line_{i}:open_intent_no_effect_record:{'null' if pid is None else pid[:12]}")
    return problems


def _check_witnessed(note: str | None, lines: list[bytes], trust: Trust, failures: list[str]) -> dict[str, Any]:
    """The witnessed checkpoint against the auditor's pinned tlog-policy and the journal's own lines."""
    from . import witness

    if note is None:
        failures.append("witnessed_checkpoint_missing")
        return {"status": "missing"}
    if not isinstance(note, str):  # a note is text; anything else is no note anyone cosigned
        failures.append("witnessed_checkpoint_invalid:note_not_text")
        return {"status": "refused"}
    try:
        verified = witness.verify_note(note, witness.parse_policy(str(trust.witness_policy)))
    except witness.NoteError as exc:
        failures.append(f"witnessed_checkpoint_invalid:{exc}")
        return {"status": "refused"}
    cp = verified.checkpoint
    out = {"status": "verified", "size": cp.size, "of": len(lines), "cosigners": sorted(verified.cosigned_at),
           "origin": cp.origin}
    if cp.size > len(lines):
        failures.append(f"witnessed_checkpoint_beyond_journal:{cp.size}:{len(lines)}")
        out["status"] = "journal_truncated"
        return out
    leaves = [witness.leaf_hash(line) for line in lines[:cp.size]]
    if witness.root(leaves) != cp.root:
        failures.append("witnessed_checkpoint_root_mismatch")
        out["status"] = "root_mismatch"
    elif cp.size < len(lines):
        out["status"] = "tail_unwitnessed"
    return out


def _check_custody(checkpoint: Mapping[str, Any] | None, supplied: bool, signer_ids: set[str],
                   delegations: Mapping[str, Delegation], trust: Trust, failures: list[str]) -> None:
    """Each signing key the auditor pinned a custody for must name that custody in the checkpoint. ``checkpoint`` is the
    predicate of the checkpoint ``verify_journal`` verified, None when it did not (the checkpoint check reports why).
    A ``keyProvenance`` that is not an object, or a delegated one whose ``root`` is not, states no custody."""
    if not supplied:
        failures.append("key_custody_checkpoint_missing")
        return
    if checkpoint is None:
        return
    roots = {delegations[k].root_key_id if k in delegations else k for k in signer_ids}
    pinned = [(kid, trust.key_custody[kid]) for kid in sorted(roots) if kid in trust.key_custody]
    if not pinned:
        return
    provenance = checkpoint.get("keyProvenance") or {}
    stated = provenance.get("root") if isinstance(provenance, dict) and provenance.get("backend") == "delegated" \
        else provenance
    if not isinstance(stated, dict):
        failures.append("key_custody_provenance_malformed")
        return
    for kid, want in pinned:
        if stated.get("backend") != want:
            failures.append(f"key_custody_differs:{kid[:12]}:{stated.get('backend')}:{want}")


def _checkpoint_against(cp: Mapping[str, Any], count: int, head: str, run: str | None, failures: list[str]) -> str:
    """A verified checkpoint against the journal: ``matches`` when it counts ``count`` lines ending at ``head``,
    ``mismatch`` otherwise; a ``run`` it must name and does not is a failure either way."""
    if cp["count"] != count:
        failures.append(f"checkpoint_count_mismatch:{cp['count']}:{count}")
        outcome = "mismatch"
    elif cp["head"] != head:
        failures.append("checkpoint_head_mismatch")
        outcome = "mismatch"
    else:
        outcome = "matches"
    if run is not None and cp.get("run") != run:
        failures.append(f"checkpoint_run_mismatch:{cp.get('run')}:{run}")
    return outcome


def _checkpoint_signer_problems(cp: Mapping[str, Any], signer_id: str, delegations: Mapping[str, Delegation],
                                trust: Trust | None) -> list[str]:
    """Why the trust refuses the checkpoint's signer: the checkpoint is the statement that rules out truncation, so its
    signer is held to every rule a line's signer is held to (``signer_problems``: a session key's certified window, the
    key, its permit and its certifying root each revoked at or before the checkpoint's ``at``). Those rules are judged at
    an instant, so an ``at`` outside the timestamp grammar is refused first (``grant_use_time_invalid``, the code
    ``check_signed_record`` gives a record whose ``at`` is no instant), never read as some other instant or raised."""
    try:
        ts(cp.get("at"))
    except ValueError:
        return ["grant_use_time_invalid"]
    return signer_problems(cp, signer_id, delegations.get(signer_id), trust)


def _unsigned_predicate(line: bytes) -> Any:
    """The predicate a line no accepted key signed states, read only for the erase it names; None when it states none."""
    try:
        return admitted_loads(unb64(admitted_loads(line)["payload"])).get("predicate")
    except Exception:  # noqa: BLE001 - a line of any bytes: it states nothing
        return None


@contextmanager
def _run_stage(failures: list[str]) -> Iterator[None]:
    """A stage of the run outside the per-line guard: one that raises refuses the run (``record_check_raised``), never a
    traceback out of the verifier, whatever a record, a checkpoint or a note holds."""
    try:
        yield
    except Exception as exc:  # noqa: BLE001 - fail closed: the run is refused and reports why
        failures.append(f"record_check_raised:{type(exc).__name__}")


def verify_journal(path: str | os.PathLike[str], public_pems: Iterable[bytes],
                   checkpoint_env: Mapping[str, Any] | None = None,
                   trust: Trust | None = None, witnessed_checkpoint: str | None = None,
                   run: str | None = None, subject_keys: SubjectKeyReader | None = None) -> dict[str, Any]:
    """Verify a journal offline: every signature, the chain, the checkpoint, and both published
    readers re-run on every embedded record. Reports the denominator (``verified`` of ``records``).

    ``path`` is the journal file or the directory holding ``journal.jsonl``. ``trust`` is what the
    auditor pins for records that rest on a grant, a quorum, an exception or a revocation list, the
    custody of each signing key (``key_custody``), and the c2sp.org/tlog-policy whose witnesses must
    have cosigned ``witnessed_checkpoint`` (``witness_policy``): a journal the customer's witness did
    not cosign then fails, offline, whatever else holds.

    Loss is reported, never inferred: ``dropped`` sums the signed gap lines, ``gaps`` and ``tornTails`` list them.
    A record is a whole line, up to its newline, as the writer and the witness tree count it. Bytes after the last
    newline are an append a writer killed mid-write never finished: not a record, reported as ``tornTail`` and
    ``tornTailBytes``, and they keep the verdict from ``PASS``. ``run`` pins the run the checkpoint must name.

    Revocation is never skipped in silence: ``revocation`` is ``checked`` (``trust.revocations`` is pinned),
    ``waived`` (the auditor set ``trust.waive_revocation``) or ``not_pinned`` (neither, or no trust at all), and a
    run whose revocation is ``not_pinned`` is never ``PASS``. With a chain pinned, a line whose ``at`` is later than the
    chain head's ``issuedAt`` is listed in ``notEstablished`` as ``revocation_not_current`` and keeps the verdict from
    ``PASS``: no list issued before ``at`` can hold a revocation in force at ``at``. ``revocationHead`` names the head
    every revocation verdict is relative to.

    The checkpoint is the statement that rules out truncation, so its signer is held to every rule a line's signer is,
    at the checkpoint's own ``at``: a key the trust refuses as a line signer (revoked by then, a session key outside its
    certified window or whose root is revoked by then) signs no checkpoint, and an ``at`` outside the timestamp grammar
    is refused before any of them. Each refusal is a failure ``checkpoint:<code>``, the code a line gets, and the
    checkpoint is ``invalid``. With a chain pinned, a checkpoint whose ``at`` is later than the chain head's ``issuedAt``
    is listed in ``notEstablished`` as ``checkpoint:revocation_not_current`` and keeps the verdict from ``PASS``.

    ``signers`` names, for every line in order, the key whose signature verified it: ``{"line": n, "signer": ...}``,
    the signer as ``authority.signer_report`` states it (its ``keyId``, the pinned ``rootKeyId`` it rests on, and the
    ``delegation`` certificate that chains a session key to that root, None for a pinned key), or None when no accepted
    key verified the line. The key id comes from the signature check, never from the envelope's unsigned ``keyid``. A
    caller checks the actor a record claims against it; a reported signer is not acceptance, so a line with problems
    (a revoked key, a session key outside its window) still names its signer, and ``failures`` say why it fails.

    Sealed values are read on every line with no key (placement, form, a checked type, an undeclared look-alike), then
    opened with ``subject_keys``, which is only read: ``sealed`` lists each value's status and each subject's, and
    ``sealedOpening`` is ``none`` (no sealed value is declared), ``checked`` (a key store was given), ``waived``
    (``trust.waive_sealed_opening``) or ``not_supplied``, which lists ``sealed_not_opened:<values>`` in
    ``notEstablished``. A key state is a failure of its subject (``<code>:<handle>``); a value that does not open fails
    its line, and a line is verified only when every value of it opened or was not asked to.

    Nothing a record holds makes this raise: a line that is not UTF-8, a checkpoint or note of any shape, a certificate
    of any content, a check that raises (its line, or the run when the stage is not a line, is refused as
    ``record_check_raised``). Only the auditor's own mistakes raise: no key pinned, a ``trust`` of the wrong type.
    """
    roots = _keys(public_pems)
    p = Path(path)
    p = p / JOURNAL_FILE if p.is_dir() else p
    # The lines a writer and the witness tree count: up to the last newline (a torn tail is reported, not read).
    # A line stays bytes, as the writer hashed it and the witness tree counts it: a line that is not UTF-8 is a line
    # ``admitted_loads`` refuses (a failure of that line), never a decoding error out of the verifier. A line is blank
    # when it holds only ASCII whitespace; any other byte makes it a line, so it counts and is checked.
    raw, torn = _whole_lines(p)
    lines = [line for line in raw if line.strip()]
    failures: list[str] = []
    delegations = _delegations(p.parent, roots, failures)
    keys = [*roots, *(d.session for d in delegations.values())]
    prev, bodies = GENESIS, []
    signer_ids: set[str] = set()
    signers: list[dict[str, Any]] = []
    outcomes: dict[str, int] = {}
    policy_allows = 0
    seen: dict[str, dict[str, Any]] = {}  # grant bodies of the authority chains verified so far, by digest
    counted: dict[str | None, Approvers] = {}  # permit id (text or null) -> the approvers its first allow counted
    not_established: list[str] = []
    revocation = trust.revocation_status if trust is not None else "not_pinned"
    ledger = sealed.Ledger()
    clean: set[int] = set()
    for i, line in enumerate(lines, 1):
        body, signer_id, problems = _check_line(i, line, keys, prev, trust, delegations, seen, counted)
        if signer_id is None:
            ledger.unsigned(i, _unsigned_predicate(line))  # an erase it names reads erase_unverified, never erased
        if body is not None:
            try:  # the outsider checks of sealed values: no key is read here
                problems = [*problems, *ledger.line(i, body.get("predicate", {}), _checked(body.get("predicateType")))]
            except Exception as exc:  # noqa: BLE001 - fail closed, as _check_line does
                problems = [*problems, f"line_{i}:record_check_raised:{type(exc).__name__}"]
        prev = _line_hash(line)
        failures.extend(problems)
        signers.append({"line": i, "signer": None if signer_id is None
                        else signer_report(signer_id, delegations.get(signer_id))})
        if body is None:
            continue
        bodies.append((i, body))
        if not problems:
            clean.add(i)
        pred = body.get("predicate", {})
        if trust is not None and revocation == "checked" and not trust.revocation_current(pred.get("at")):
            not_established.append(f"line_{i}:revocation_not_current")
        if (pred.get("phase") == "authorize" and pred.get("decision") == "allow"
                and pred.get("reason") == NO_APPROVAL_REQUIRED):
            policy_allows += 1
        if pred.get("phase") == "effect" and isinstance(pred.get("outcome"), str) and pred["outcome"]:
            outcomes[pred["outcome"]] = outcomes.get(pred["outcome"], 0) + 1
    with _run_stage(failures):
        failures.extend(_cross_checks(bodies, trust.possession_skew_seconds if trust is not None else DEFAULT_SKEW))
    checkpoint = "not_supplied"
    cp: dict[str, Any] | None = None
    if checkpoint_env is not None:
        checkpoint = "invalid"
        with _run_stage(failures):
            try:
                payload, cp_signer = open_envelope(dict(checkpoint_env), keys)
                signer_ids.add(cp_signer)
                signed = admitted_loads(payload)
                cp = signed.get("predicate") if isinstance(signed, dict) else None
                if not isinstance(cp, dict):
                    cp = None
                    raise ValueError("record_statement_malformed")
                refused = _checkpoint_signer_problems(cp, cp_signer, delegations, trust)
                if refused:
                    # A checkpoint whose signer the trust refuses states nothing: its count, head and custody included.
                    failures.extend(f"checkpoint:{p}" for p in refused)
                    cp = None
                else:
                    if revocation == "checked" and trust is not None and not trust.revocation_current(cp["at"]):
                        not_established.append("checkpoint:revocation_not_current")
                    checkpoint = _checkpoint_against(cp, len(lines), prev, run, failures)
            except (ValueError, KeyError, TypeError) as exc:
                failures.append(f"checkpoint_invalid:{exc}")
                checkpoint = "invalid"
    sealed_report: dict[str, Any] = {"values": [], "subjects": []}
    opening = "none"
    with _run_stage(failures):
        waived = trust is not None and trust.waive_sealed_opening
        sealed_report, opening, sealed_failures, unopened = ledger.report(subject_keys, waived)
        failures.extend(sealed_failures)
        not_established.extend(unopened)
    verified = len(clean - ledger.refused_lines)
    witnessed = None
    if trust is not None and trust.witness_policy is not None:
        witnessed = {"status": "refused"}
        with _run_stage(failures):
            witnessed = _check_witnessed(witnessed_checkpoint, lines, trust, failures)
    if trust is not None and trust.key_custody:
        with _run_stage(failures):
            _check_custody(cp, checkpoint_env is not None, signer_ids, delegations, trust, failures)
    gaps: list[dict[str, Any]] = []
    torn_lines: list[dict[str, Any]] = []
    with _run_stage(failures):
        gaps, torn_lines = _loss_report(bodies)
    torn_tail = {"afterSeq": len(lines), "bytes": torn} if torn else None
    if failures:
        verdict = "FAIL"
    elif revocation == "not_pinned" or not_established:
        verdict = "NOT_ESTABLISHED"  # no revocation was checked, or the pinned chain is older than a line it judges
    elif torn_tail is not None:
        verdict = "NOT_ESTABLISHED"  # a writer died mid-line: what it was writing is not in the journal
    elif witnessed is not None and witnessed["status"] != "verified":
        verdict = "NOT_ESTABLISHED"  # the tail past the witnessed size rests on the authority alone
    elif checkpoint != "matches":
        verdict = "NOT_ESTABLISHED"  # every line holds, but truncation cannot be ruled out
    else:
        verdict = "PASS"
    return {"verdict": verdict, "records": len(lines), "verified": verified, "failures": failures,
            "checkpoint": checkpoint, "witnessed": witnessed, "outcomes": outcomes, "policyAllows": policy_allows,
            "dropped": sum(g["dropped"] for g in gaps), "gaps": gaps, "tornTails": torn_lines, "tornTail": torn_tail,
            "tornTailBytes": torn, "statements": [body for _, body in bodies], "revocation": revocation,
            "revocationHead": trust.revocation_head() if trust is not None else None,
            "notEstablished": not_established, "signers": signers, "sealedOpening": opening, "sealed": sealed_report}
