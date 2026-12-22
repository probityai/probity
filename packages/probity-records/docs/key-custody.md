# Key custody and the customer-held witness key

The signing key does not have to live next to the agent. `VaultTransitKey`, `AwsKmsKey` and `GcpKmsKey` sign
through HashiCorp Vault transit, AWS KMS or Cloud KMS Ed25519, so the private key never leaves the service.
Each pins its public key at construction and refuses a service that answers with another one. `delegate`
issues a short-lived session key signed by a root key for one scope, and `verify_delegation` re-checks the
certificate offline ([probity-key-delegation/v2](key-delegation.md)). The key's provenance travels in every permit and checkpoint it signs.

The witness key belongs to the customer. The journal publishes a C2SP tlog checkpoint feed. A witness the
customer runs, with a key we never hold, cosigns each checkpoint over an RFC 9162 consistency proof and refuses a
split view with HTTP 422. `Witness` and `serve_witness` are the server, `Feed` the client. The auditor pins a
`c2sp.org/tlog-policy` naming that witness, and `verify_journal` then fails with `witness_quorum_not_met`
unless the journal carries the cosignature. An independent witness built only from `golang.org/x/mod`,
`transparency-dev/formats` and `transparency-dev/merkle` completes the same handshake
(`interop/go-witness/interop.py`).

## A key held in ssh-agent

`SshAgentKey` signs with a plain `ssh-ed25519` key held in an ssh-agent, over the agent's Unix socket (RFC 9987).
For such a key the agent's answer to a sign request unwraps (RFC 8709) to the RFC 8032 Ed25519 signature of exactly
the bytes sent, so a record signed through the agent verifies under the same public key with any Ed25519 verifier.
No key file exists for the signing code to read; only a process that can reach the agent's socket signs.

```python
from probity_records import Journal, SshAgentKey
from probity_records.clock import SystemClock

key = SshAgentKey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... signer", socket=None, timeout=10.0)
journal = Journal("records", key, clock=SystemClock())
```

- **The pin is the caller's.** `public` is an `Ed25519PublicKey` or one OpenSSH public key line: `ssh-ed25519`, one
  space, the key in canonical base64, and optionally one space and a printable comment, with at most one final line
  feed. Nothing is learned from the agent. The constructor asks the agent for its identities and refuses unless that
  exact key blob is listed; a security key (`sk-ssh-ed25519@openssh.com`) or a certificate of the same key never
  stands in for it.
- **Other key types are refused before anything is sent.** An agent signs with RSA, ECDSA and the rest when asked,
  so the backend itself refuses every pin that is not a plain `ssh-ed25519` key, at construction. A small-order point
  (the identity point and the seven other low-order points) or a non-canonical encoding is refused too, because a fixed
  64-byte answer verifies under such a pin over every message.
- **Every answer is checked.** The answer must be one SSH_AGENT_SIGN_RESPONSE holding exactly `ssh-ed25519` and a
  64-byte signature, with nothing before or after, and the signature must verify over the data under the pin. A
  signature from another key, or over other data, never leaves `sign`.
- **One deadline per call.** `socket` is a path, or `None` for `SSH_AUTH_SOCK`, read once at construction. Each call
  opens one connection and sends one request with flags 0, and `timeout` (above 0, at most 600 seconds, measured on
  the injected `clock`'s monotonic time) bounds the whole call, so an agent that hangs, drips bytes or waits on a
  confirmation prompt ends the call within it. Data of more than 262080 bytes is refused before it is sent: OpenSSH's
  agent closes a connection whose message exceeds 256 KiB.
- **One refusal.** Every pin, argument or answer outside the above raises `SshAgentRefused`, a `SigningError`, whose
  `code` is `SSH_AGENT_REFUSED` and whose `reason` is one of `key_not_ed25519`, `argument_invalid`,
  `agent_unreachable`, `key_absent`, `agent_refused`, `message_too_large`, `response_malformed` and
  `signature_unverified`. The message starts `ssh_agent_refused: <reason>: `. A key removed after construction, a
  destination-constrained key and a locked agent at sign time all meet the agent's own refusal (`agent_refused`). A
  locked agent lists no keys, so at construction it reads as an agent that holds none (`key_absent`): nothing on the
  wire tells locked from empty. These are
  signing refusals, never written into a record, so they are not in the refusal-code registry.
- **Provenance names the key and nothing else.** It is `{"backend": "ssh-agent", "key": "SHA256:<fingerprint>"}`,
  the OpenSSH fingerprint of the key blob. It never carries the socket path, the agent's comment for the key, or a
  user or host name, because provenance is written into checkpoints and permits that others read.

**What the signature claims.** A record signed this way says that a process able to use the key's agent signed it.
It does not say that anyone was present or confirmed the request: an unconstrained key in a running agent signs
whatever a process with access to the socket sends it. A key loaded with a confirmation constraint (`ssh-add -c`)
makes each signature wait for a person, and the deadline bounds that wait too. A security-key (`sk-`) signature,
which can carry a presence flag, is a different signature format and is not accepted here.

The agent key can be a delegation root: `delegate(SshAgentKey(...), scope)` certifies a session key with one agent
signature per window. The tests run against a fake agent and against OpenSSH's own `ssh-agent` on a private socket.
`vectors/ssh_agent/` holds one sign request and its answer (`vector.json`), a real agent's answers for every record
of the shared authority and exception vectors (`transcripts.json`, written by
`scripts/capture_ssh_agent_transcripts.py`), and their `SHA256SUMS`.
