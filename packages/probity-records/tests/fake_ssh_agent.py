"""An ssh-agent for tests: a fake that speaks RFC 9987 on a private Unix socket, and a real OpenSSH agent.

``FakeAgent`` holds real Ed25519 keys and answers each request with what a test asks for: the correct answer by
default, or any bytes, half an answer, no answer, or one byte at a time. It counts connections and keeps every request
it receives, so a test can show that nothing reached the socket or that a request carried exactly the bytes it should.

``RealAgent`` starts ``ssh-agent -D`` on a socket of its own and stops it by process group, checking the group is gone.

Both listen in a short ``tempfile.mkdtemp`` directory (a Unix socket path holds at most 108 bytes) and never touch the
host's ``SSH_AUTH_SOCK``.
"""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

FAILURE, REQUEST_IDENTITIES, IDENTITIES_ANSWER, SIGN_REQUEST, SIGN_RESPONSE, LOCK = 5, 11, 12, 13, 14, 22
ED25519 = b"ssh-ed25519"


def sstr(data: bytes) -> bytes:
    """An SSH string: a uint32 length, then the bytes."""
    return len(data).to_bytes(4, "big") + data


def frame(body: bytes) -> bytes:
    """One agent message on the wire: the uint32 length prefix, then the body."""
    return sstr(body)


def blob(public: Ed25519PublicKey) -> bytes:
    """The ssh-ed25519 key blob of a public key."""
    return sstr(ED25519) + sstr(public.public_bytes(Encoding.Raw, PublicFormat.Raw))


def sign_answer(signature: bytes, name: bytes = ED25519) -> bytes:
    """A whole SSH_AGENT_SIGN_RESPONSE message, framed."""
    return frame(bytes([SIGN_RESPONSE]) + sstr(sstr(name) + sstr(signature)))


def identities_answer(blobs: list[bytes]) -> bytes:
    """A whole SSH_AGENT_IDENTITIES_ANSWER message listing ``blobs`` with short comments, framed."""
    body = bytes([IDENTITIES_ANSWER]) + len(blobs).to_bytes(4, "big")
    for i, b in enumerate(blobs):
        body += sstr(b) + sstr(b"key-%d" % i)
    return frame(body)


def parse_sign_request(body: bytes) -> tuple[bytes, bytes, int]:
    """The key blob, data and flags of a sign request body (type byte first)."""
    assert body[0] == SIGN_REQUEST
    off = 1
    n = int.from_bytes(body[off:off + 4], "big")
    key_blob = body[off + 4:off + 4 + n]
    off += 4 + n
    n = int.from_bytes(body[off:off + 4], "big")
    data = body[off + 4:off + 4 + n]
    off += 4 + n
    flags = int.from_bytes(body[off:off + 4], "big")
    assert off + 4 == len(body)
    return key_blob, data, flags


@dataclass
class Reply:
    """What the fake sends for one request: ``wire`` bytes, sent whole (``send``), cut in half before the agent closes
    (``half``), never (``hang``: the connection stays open), or one byte every ``every`` seconds (``drip``)."""

    wire: bytes = b""
    mode: str = "send"
    every: float = 0.0
    delay: float = 0.0


Responder = Callable[[bytes], "Reply | bytes"]


def _read_exact(conn: socket.socket, n: int) -> bytes | None:
    out = b""
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            return None
        out += chunk
    return out


class FakeAgent:
    """A fake ssh-agent holding ``keys``; ``listed`` blobs are also listed in its identities answer.

    ``on_sign`` and ``on_identities`` replace the correct answers: each takes the request body and returns ``Reply`` or
    the framed bytes to send.
    """

    def __init__(self, keys: list[Ed25519PrivateKey] | None = None, *, listed: list[bytes] | None = None) -> None:
        self.keys = list(keys or [])
        self.listed = list(listed or [])
        self.on_sign: Responder | None = None
        self.on_identities: Responder | None = None
        self.requests: list[bytes] = []
        self.connections = 0
        self.dir = tempfile.mkdtemp(prefix="pr-agent-")
        self.path = os.path.join(self.dir, "s")
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(self.path)
        self._server.listen(64)
        self._threads: list[threading.Thread] = []
        self._accept = threading.Thread(target=self._serve, daemon=True)
        self._accept.start()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def sign_requests(self) -> list[bytes]:
        with self._lock:
            return [r for r in self.requests if r[:1] == bytes([SIGN_REQUEST])]

    def correct_identities(self, _body: bytes) -> bytes:
        return identities_answer(self.listed + [blob(k.public_key()) for k in self.keys])

    def correct_sign(self, body: bytes) -> bytes:
        key_blob, data, _flags = parse_sign_request(body)
        for key in self.keys:
            if blob(key.public_key()) == key_blob:
                return sign_answer(key.sign(data))
        return frame(bytes([FAILURE]))

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            with self._lock:
                self.connections += 1
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            self._threads.append(t)
            t.start()

    def _handle(self, conn: socket.socket) -> None:
        with conn:
            try:
                while not self._stop.is_set():
                    head = _read_exact(conn, 4)
                    if head is None:
                        return
                    body = _read_exact(conn, int.from_bytes(head, "big"))
                    if body is None:
                        return
                    with self._lock:
                        self.requests.append(body)
                    if body[:1] == bytes([REQUEST_IDENTITIES]):
                        reply = (self.on_identities or self.correct_identities)(body)
                    elif body[:1] == bytes([SIGN_REQUEST]):
                        reply = (self.on_sign or self.correct_sign)(body)
                    else:
                        reply = frame(bytes([FAILURE]))
                    if not self._send(conn, reply if isinstance(reply, Reply) else Reply(reply)):
                        return
            except OSError:
                return

    def _send(self, conn: socket.socket, reply: Reply) -> bool:
        """Send one reply; False when the connection is to be closed after it."""
        if reply.delay:
            self._stop.wait(reply.delay)
        if reply.mode == "send":
            conn.sendall(reply.wire)
            return True
        if reply.mode == "half":
            conn.sendall(reply.wire[: len(reply.wire) // 2])
            return False
        if reply.mode == "hang":
            self._stop.wait()
            return False
        for i in range(len(reply.wire)):  # drip
            if self._stop.wait(reply.every):
                return False
            conn.sendall(reply.wire[i:i + 1])
        return True

    def close(self) -> None:
        self._stop.set()
        try:
            self._server.close()
        finally:
            for t in self._threads:
                t.join(timeout=5)
            shutil.rmtree(self.dir, ignore_errors=True)


def openssh_line(public: Any, comment: str | None = None) -> str:
    """The OpenSSH public key line of ``public``, with ``comment`` after one space."""
    line = public.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")
    return line if comment is None else f"{line} {comment}"


class RealAgent:
    """An OpenSSH ``ssh-agent -D`` on a private socket, stopped by process group with the group checked gone."""

    def __init__(self) -> None:
        missing = [b for b in ("ssh-agent", "ssh-add", "ssh") if shutil.which(b) is None]
        if missing:
            raise FileNotFoundError(missing[0])
        self.dir = tempfile.mkdtemp(prefix="pr-ssha-")
        self.path = os.path.join(self.dir, "s")
        self.env = {**{k: v for k, v in os.environ.items() if k != "SSH_AUTH_SOCK"}, "SSH_AUTH_SOCK": self.path}
        self.proc = subprocess.Popen(["ssh-agent", "-D", "-a", self.path], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, start_new_session=True)
        ready = threading.Event()
        for _ in range(200):
            if os.path.exists(self.path):
                break
            ready.wait(0.025)
        else:
            self.close()
            raise RuntimeError("ssh-agent did not create its socket")

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @staticmethod
    def version() -> str:
        out = subprocess.run(["ssh", "-V"], capture_output=True, text=True, check=True)
        return (out.stderr or out.stdout).splitlines()[0]

    def add(self, key: Any) -> None:
        """Load a private key into the agent through ssh-add, from a 0600 file in the agent's own directory."""
        path = Path(self.dir) / f"k{len(os.listdir(self.dir))}"
        path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
        path.chmod(0o600)
        subprocess.run(["ssh-add", "-q", str(path)], env=self.env, check=True, capture_output=True)
        path.unlink()

    def call(self, body: bytes) -> bytes:
        """Send one message and return the whole framed answer."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(self.path)
            s.sendall(frame(body))
            head = _read_exact(s, 4)
            assert head is not None, "the agent closed before answering"
            rest = _read_exact(s, int.from_bytes(head, "big"))
            assert rest is not None, "the agent closed mid-answer"
            return head + rest

    def close(self) -> None:
        pgid = self.proc.pid
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        self.proc.wait(timeout=10)
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            pass
        else:
            os.killpg(pgid, signal.SIGKILL)
            raise RuntimeError("the ssh-agent process group outlived SIGTERM")
        shutil.rmtree(self.dir, ignore_errors=True)
