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
