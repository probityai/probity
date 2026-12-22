# Conditional append

`Journal.head()` returns the journal's head, `JournalHead(seq, digest)`: the last line's `seq` and the SHA-256 of its
bytes (0 and 64 zeros for an empty journal). `journal.append(..., expect_head=head.digest)` appends only if the head is
still that one; `expect_head` also takes a `seq`, which pins the line count but not the line. The comparison runs
under the journal's file lock after the head is refreshed from disk, so of several writers in any number of processes
that expect the same head exactly one appends, and each other one gets `JournalHeadMismatch` (code
`journal_head_mismatch`) whose `head` names the head it found; nothing of a refused append is written. A torn tail left
by a crashed writer is cut and recorded first, as on every append, which moves the head, so a conditional append that
meets one is refused with the new head and can retry against it. An `expect_head` that is neither a line digest (64
lower-case hex characters) nor a `seq` (an int of 0 or more, never a bool) is the caller's mistake: a `ValueError` or
`TypeError` whose message starts with the code `journal_expect_head_invalid`, raised before the journal or its lock file
is opened, so nothing is created or written.

## An unreadable line

Every whole line a journal instance reads is admitted before its cached head moves past it: the line parses as a signed statement with a predicate, its `seq` is the exact integer one more than the head's and its `prev` the head's digest (a line of only ASCII whitespace is not a line). The first line that fails is never skipped, chained over or cut: `head()`, `append()`, `gap()` and `checkpoint()` raise `JournalLineUnreadable` (code `journal_line_unreadable`) and `witness.LagGate` answers with the code, nothing is written, and every later call refuses the same way, in this process and any other, until the bytes change. The refusal names `offset` (the byte where the admitted lines end), `line` (the position the refused line would take), `reason` (`parse`, `seq` or `prev`), `size` (the refused line's bytes with its line feed) and `sha256` (the digest of its bytes without it). To resolve it, move the bytes from `offset` to the end aside, kept as evidence, and truncate the file to `offset`, or restore the file from a copy; an instance reads a file replaced or cut under it again from its start. A statement no reader would admit (NaN, a lone surrogate, a number no double holds, nesting or size past the reader's limits, or a value JSON cannot hold) is refused before anything is opened or written, with `JournalAppendInadmissible` (code `journal_append_inadmissible`, a `ValueError`).
