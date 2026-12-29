# Changes

## 0.3.0

- Several callers at once send one operation once: processes that open the same journal file on one machine, guards
  and threads that share a `Journal`, and blocking and async calls of one guard. Before, each of them could send.
- A journal opened earlier shows what other processes have written since.
- A system clock set back no longer lets an old "not there" answer settle a newer lost attempt.
- `Lookup(present=None)` raises. It was read as "the owner does not hold it", and the operation was sent again. Return
  `None` in place of a `Lookup` when the owner cannot say.
- A journal deleted, replaced or cut short while in use stops the next call before it sends.
- A call interrupted at any point, by Ctrl-C or a signal handler that raises, lets go of its operation.
- A journal file needs Linux or macOS, and a folder the process can create files in. In memory it works everywhere.

Upgrade every process that shares a journal file together: earlier versions take no claim.

## 0.2.2

- The `testing` extra installs beside current releases of agent-evidence-vectors (`>=0.32.1,<1`).
- A deduplicating owner is asked before a key is sent again. One that has forgotten the key, and cannot say finally
  whether it holds the effect, is not sent it twice: the outcome is unknown.

## 0.2.1

- A line torn by a stop mid-write is cut before the next one is added, so the file stays readable.

## 0.2.0

- A call with no thread and no `key_from` is refused. In 0.1.0 a second caller with the same arguments was told that a
  write was committed when it was never sent.
