"""Where a record's signature comes from: a key the signing code never holds in the agent's process.

Every backend here signs Ed25519, so the records, permits and checkpoints it signs verify under the
same public key with any Ed25519 verifier (Python, Rust, Go, TypeScript) and nothing else changes.

- ``Signer`` (core) holds a local key: for tests, demos and the separate-uid authority service.
- ``VaultTransitKey``: HashiCorp Vault (or OpenBao) transit engine, ``ed25519`` key type.
- ``AwsKmsKey``: AWS KMS, key spec ``ECC_NIST_EDWARDS25519``, algorithm ``ED25519_SHA_512``.
- ``GcpKmsKey``: Google Cloud KMS, algorithm ``EC_SIGN_ED25519``.
- ``SshAgentKey``: a plain ``ssh-ed25519`` key held in an ssh-agent, over its Unix socket (RFC 9987).
- ``delegate``: a short-lived session key in the signing process's memory, certified by any of the
  above for one scope (``DelegationScope``: hierarchy, custody, tenant, declared window). A KMS round
  trip per permit costs a network call and a fee, and AWS caps a raw Ed25519 message at 4096 bytes; the
  session key signs the hot path and the root signs once per window. The certificate format is
  ``probity-key-delegation/v2`` (docs/key-delegation.md); its window is half-open, [notBefore, notAfter).

Each backend checks every signature it is handed under the public key it pinned at construction, so a
backend that answers with another key's signature (a swapped key version, a misrouted request) fails
the call instead of writing a record no verifier accepts. Each names its custody in ``provenance``,
which the journal's checkpoint and every permit carry and an auditor compares with what it pinned.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import socket as _socket
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
)

from .clock import NS_PER_S, Clock, SystemClock
from .core import _b64, admitted_loads, as_itself, canonical, key_id, load_public, unb64
from .grants import ts as _instant

DELEGATION_DOMAIN = b"probity-key-delegation-v2\x00"
DELEGATION_FORMAT = "probity-key-delegation/v2"
#: Formats this version refuses by name (``delegation_format_retired``): a v1 certificate states no hierarchy,
#: custody or tenant, and its readers counted the notAfter instant inside the window.
RETIRED_DELEGATION_FORMATS = ("probity-key-delegation/v1",)
#: The three disjoint root hierarchies a window key is certified in.
HIERARCHIES = ("authority", "identity", "record")
#: Who holds the root: the party that runs the records service ("ours"), the tenant ("customer"), or a party that
#: is neither ("custodian").
CUSTODIES = ("custodian", "customer", "ours")
DELEGATION_MEMBERS = frozenset({"custody", "format", "hierarchy", "notAfter", "notBefore", "rootKeyId",
                                "rootProvenance", "sessionKey", "tenant", "windowS"})
TENANT_MAX = 256
#: Every refusal ``verify_delegation`` raises, in the order a reader checks for them (docs/key-delegation.md).
DELEGATION_CODES = ("delegation_shape", "delegation_format_retired", "delegation_format_unknown",
                    "delegation_members_invalid", "delegation_hierarchy_invalid", "delegation_custody_invalid",
                    "delegation_record_root_customer_custody", "delegation_tenant_invalid", "delegation_window_invalid",
                    "delegation_time_invalid", "delegation_window_empty", "delegation_window_exceeds_declared",
                    "delegation_root_provenance_invalid", "delegation_session_key_invalid", "delegation_unverified",
                    "delegation_root_key_id_mismatch")
WINDOW_MAX_S = 2**53 - 1
#: The window is compared in whole microseconds, as integers: ``timedelta(seconds=WINDOW_MAX_S)`` overflows, so a
#: declared window near the top of its range must never pass through one.
MICROS_PER_S = 1_000_000
_MICROSECOND = timedelta(microseconds=1)
AWS_RAW_LIMIT = 4096
_SYSTEM_CLOCK = SystemClock()


class SigningError(RuntimeError):
    """A backend refused to sign, or answered with a signature its pinned key does not accept."""


@runtime_checkable
class SigningKey(Protocol):
    """What the journal, permits and checkpoints need from a key: sign bytes, name the key."""

    @property
    def public(self) -> Ed25519PublicKey: ...

    @property
    def key_id(self) -> str: ...

    @property
    def provenance(self) -> Mapping[str, Any]: ...

    def public_pem(self) -> bytes: ...

    def sign(self, data: bytes) -> bytes: ...


class _PinnedKey:
    """Shared by the remote backends: the public key is fetched once and every signature checked."""

    _public: Ed25519PublicKey

    @property
    def public(self) -> Ed25519PublicKey:
        return self._public

    @property
    def key_id(self) -> str:
        return key_id(self._public)

    def public_pem(self) -> bytes:
        return self._public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    def _checked(self, data: bytes, read: Callable[[], bytes]) -> bytes:
        """The signature ``read`` takes from the service's answer, once the pinned key accepts it.

        An answer with no signature where the service puts one (a missing member, a null, a string
        where bytes belong, a Vault value without its version prefix) raises ``SigningError`` like
        a signature from another key, so a caller handles every bad answer in one place.
        """
        try:
            sig = read()
        except SigningError:
            raise
        except (KeyError, IndexError, TypeError, AttributeError, ValueError) as exc:
            raise SigningError(f"{type(self).__name__} answered without a readable signature: {exc!r}") from exc
        try:
            self._public.verify(sig, data)
        except InvalidSignature as exc:
            raise SigningError(f"{type(self).__name__} returned a signature its pinned key does not accept") from exc
        return sig


def _octets(value: Any) -> bytes:
    """Bytes a service returned, refusing text, numbers and null (``bytes(5)`` is five zeros)."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"signature is {type(value).__name__}, not bytes")
    return bytes(value)


def _raw_public(raw: bytes) -> Ed25519PublicKey:
    if len(raw) != 32:
        raise SigningError("expected a 32-byte Ed25519 public key")
    return Ed25519PublicKey.from_public_bytes(raw)


@dataclass
class VaultTransitKey(_PinnedKey):
    """Vault transit key ``mount/keys/name`` of type ``ed25519``; token from ``token`` or ``VAULT_TOKEN``.

    ``version`` pins one key version; left ``None`` it pins the latest version at construction, so a
    later rotation never silently changes the key a running authority signs with.
    """

    address: str
    name: str
    mount: str = "transit"
    version: int | None = None
    token: str | None = None
    namespace: str | None = None
    opener: Callable[..., Any] = urllib.request.urlopen
    timeout: float = 10.0

    def __post_init__(self) -> None:
        info = self._call("GET", f"keys/{self.name}")["data"]
        if info.get("type") != "ed25519":
            raise SigningError(f"Vault transit key {self.name!r} is {info.get('type')!r}, not ed25519")
        if self.version is None:
            self.version = int(info["latest_version"])
        entry = info["keys"].get(str(self.version))
        if not isinstance(entry, Mapping) or "public_key" not in entry:
            raise SigningError(f"Vault transit key {self.name!r} has no version {self.version}")
        self._public = _raw_public(unb64(entry["public_key"]))

    def _call(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        token = self.token or os.environ.get("VAULT_TOKEN")
        if not token:
            raise SigningError("no Vault token (pass token= or set VAULT_TOKEN)")
        headers = {"X-Vault-Token": token, **({"X-Vault-Namespace": self.namespace} if self.namespace else {})}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.address.rstrip('/')}/v1/{self.mount}/{path}", data=data,
                                     headers=headers, method=method)
        with self.opener(req, timeout=self.timeout) as resp:
            answer: dict[str, Any] = admitted_loads(resp.read())
        return answer

    @property
    def provenance(self) -> Mapping[str, Any]:
        return {"backend": "vault-transit", "key": f"{self.mount}/{self.name}", "version": self.version}

    def sign(self, data: bytes) -> bytes:
        out = self._call("POST", f"sign/{self.name}", {"input": _b64(data), "key_version": self.version})

        def read() -> bytes:
            text = out["data"]["signature"]
            if not isinstance(text, str):
                raise TypeError(f"signature is {type(text).__name__}, not text")
            prefix = f"vault:v{self.version}:"
            if not text.startswith(prefix):
                parts = text.split(":")
                named = parts[1] if len(parts) > 2 and parts[0] == "vault" else "no version"
                raise SigningError(f"Vault signed with another key version: {named!r}")
            return unb64(text[len(prefix):])

        return self._checked(data, read)


@dataclass
class AwsKmsKey(_PinnedKey):
    """An AWS KMS key of spec ``ECC_NIST_EDWARDS25519``; ``client`` defaults to ``boto3.client("kms")``.

    KMS signs a raw Ed25519 message of at most 4096 bytes; larger messages raise ``SigningError``.
    Wrap the key with ``delegate`` for journals whose records carry approval bindings.
    """

    key: str
    client: Any = None
    region: str | None = None

    def __post_init__(self) -> None:
        if self.client is None:
            import boto3  # type: ignore[import-not-found]  # only when no client is passed; boto3 is not a dependency

            self.client = boto3.client("kms", region_name=self.region)
        out = self.client.get_public_key(KeyId=self.key)
        if out.get("KeySpec") != "ECC_NIST_EDWARDS25519":
            raise SigningError(f"KMS key {self.key!r} is {out.get('KeySpec')!r}, not ECC_NIST_EDWARDS25519")
        public = load_der_public_key(out["PublicKey"])
        if not isinstance(public, Ed25519PublicKey):
            raise SigningError("KMS returned a public key that is not Ed25519")
        self._public = public
        self._arn = str(out.get("KeyId", self.key))

    @property
    def provenance(self) -> Mapping[str, Any]:
        return {"backend": "aws-kms", "key": self._arn}

    def sign(self, data: bytes) -> bytes:
        if len(data) > AWS_RAW_LIMIT:
            raise SigningError(f"AWS KMS signs at most {AWS_RAW_LIMIT} raw bytes; this message is {len(data)}"
                               " (sign through delegate(AwsKmsKey(...)))")
        out = self.client.sign(KeyId=self.key, Message=data, MessageType="RAW", SigningAlgorithm="ED25519_SHA_512")
        return self._checked(data, lambda: _octets(out["Signature"]))


@dataclass
class GcpKmsKey(_PinnedKey):
    """A Cloud KMS key version ``projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/V``
    with algorithm ``EC_SIGN_ED25519``; ``client`` defaults to ``KeyManagementServiceClient()``."""

    name: str
    client: Any = None

    def __post_init__(self) -> None:
        if self.client is None:
            from google.cloud import kms  # type: ignore[import-not-found]  # only when no client is passed; not a dependency

            self.client = kms.KeyManagementServiceClient()
        out = self.client.get_public_key(request={"name": self.name})
        algorithm = getattr(out.algorithm, "name", str(out.algorithm))
        if algorithm != "EC_SIGN_ED25519":
            raise SigningError(f"Cloud KMS key {self.name!r} is {algorithm!r}, not EC_SIGN_ED25519")
        self._public = load_public(out.pem.encode())

    @property
    def provenance(self) -> Mapping[str, Any]:
        return {"backend": "gcp-kms", "key": self.name}

    def sign(self, data: bytes) -> bytes:
        out = self.client.asymmetric_sign(request={"name": self.name, "data": data})
        return self._checked(data, lambda: _octets(out.signature))


#: RFC 9987 message numbers this backend sends and reads.
_SSH_AGENTC_REQUEST_IDENTITIES, _SSH_AGENT_IDENTITIES_ANSWER = 11, 12
_SSH_AGENTC_SIGN_REQUEST, _SSH_AGENT_SIGN_RESPONSE = 13, 14
_SSH_ED25519 = b"ssh-ed25519"
#: OpenSSH's ssh-agent closes a connection whose message length exceeds this (ssh-agent.c AGENT_MAX_LEN, 256 KiB);
#: an answer this backend reads is held to it too.
SSH_AGENT_MAX_LEN = 262144
#: The most data one sign request carries: the request is the type byte, string(51-byte blob), string(data) and the
#: uint32 flags, and the whole of it is at most SSH_AGENT_MAX_LEN.
SSH_AGENT_DATA_MAX = SSH_AGENT_MAX_LEN - 1 - 4 - 51 - 4 - 4
#: The most identities an answer may list.
SSH_AGENT_IDENTITIES_MAX = 2048
SSH_AGENT_TIMEOUT_MAX_S = 600
#: Every reason ``SshAgentRefused`` names.
SSH_AGENT_REASONS = ("key_not_ed25519", "argument_invalid", "agent_unreachable", "key_absent", "agent_refused",
                     "message_too_large", "response_malformed", "signature_unverified")


class SshAgentRefused(SigningError):
    """``SshAgentKey`` refused a pin, an argument or an agent's answer. ``code`` is ``SSH_AGENT_REFUSED``; ``reason``
    is one of ``SSH_AGENT_REASONS``; the message starts ``ssh_agent_refused: <reason>: ``."""

    code = "SSH_AGENT_REFUSED"

    def __init__(self, reason: str, detail: str) -> None:
        if reason not in SSH_AGENT_REASONS:
            raise ValueError(f"no ssh-agent refusal reason {reason!r}")
        self.reason = reason
        self.detail = detail
        super().__init__(f"ssh_agent_refused: {reason}: {detail}")

    def __reduce__(self) -> tuple[Any, ...]:
        return as_itself(self)


def _sstr(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _ed25519_blob(raw: bytes) -> bytes:
    return _sstr(_SSH_ED25519) + _sstr(raw)


class _Frame:
    """A cursor over one received message: every read stays inside it or raises ``response_malformed``."""

    def __init__(self, data: bytes, what: str) -> None:
        self.data, self.at, self.what = data, 0, what

    def uint32(self) -> int:
        if self.at + 4 > len(self.data):
            raise SshAgentRefused("response_malformed", f"{self.what}: a length runs past the message")
        value = int.from_bytes(self.data[self.at:self.at + 4], "big")
        self.at += 4
        return value

    def string(self) -> bytes:
        n = self.uint32()
        if n > len(self.data) - self.at:
            raise SshAgentRefused("response_malformed", f"{self.what}: a string runs past the message")
        value = self.data[self.at:self.at + n]
        self.at += n
        return value

    def end(self) -> None:
        if self.at != len(self.data):
            raise SshAgentRefused("response_malformed", f"{self.what}: {len(self.data) - self.at} bytes trail it")


def _printable_comment(text: str) -> bool:
    return bool(text) and text[0] != " " and text[-1] != " " and all(" " <= c <= "~" for c in text)


def _timeout_ok(timeout: Any) -> bool:
    """A number of seconds above 0 and at most SSH_AGENT_TIMEOUT_MAX_S. An int is compared as an int: math.isfinite
    converts to float first, and an int past the float range would raise OverflowError."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        return False
    if isinstance(timeout, float) and not math.isfinite(timeout):
        return False
    return 0 < timeout <= SSH_AGENT_TIMEOUT_MAX_S


_ED25519_P = (1 << 255) - 19
# The y coordinate of every point of order 1, 2, 4 and 8 on edwards25519 (either sign of x). A key at one of them
# has a signature that verifies over every message, so no pin may be one.
_SMALL_ORDER_Y = frozenset({
    0, 1, _ED25519_P - 1,
    int.from_bytes(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), "little"),
    int.from_bytes(bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little"),
})


def _weak_ed25519_point(raw: bytes) -> bool:
    """True for a non-canonical y (not below p) or a small-order point."""
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    return y >= _ED25519_P or y in _SMALL_ORDER_Y


def _ssh_pin(public: Any) -> bytes:
    """The 32 raw bytes of the pinned key: an ``Ed25519PublicKey``, or one OpenSSH line ``ssh-ed25519 SP base64
    [SP comment] [LF]`` whose blob is exactly string ssh-ed25519 || string(32 bytes). Anything else, and a small-order
    or non-canonical point, is ``key_not_ed25519``."""
    raw = _ssh_pin_bytes(public)
    if _weak_ed25519_point(raw):
        raise SshAgentRefused("key_not_ed25519", "the pin is a small-order or non-canonical Ed25519 point")
    return raw


def _ssh_pin_bytes(public: Any) -> bytes:
    if isinstance(public, Ed25519PublicKey):
        return public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if not isinstance(public, str):
        raise SshAgentRefused("key_not_ed25519", f"a pin is an Ed25519PublicKey or an OpenSSH line, not "
                                                 f"{type(public).__name__}")
    line = public.removesuffix("\n")
    if not all(" " <= c <= "~" for c in line):
        raise SshAgentRefused("key_not_ed25519", "a pin line is printable ASCII with at most one final line feed")
    fields = line.split(" ", 2)
    if len(fields) < 2 or fields[0] != "ssh-ed25519" or (len(fields) == 3 and not _printable_comment(fields[2])):
        raise SshAgentRefused("key_not_ed25519", "a pin line is 'ssh-ed25519 <base64> [comment]', one space apart")
    try:
        blob = unb64(fields[1])
    except ValueError:
        raise SshAgentRefused("key_not_ed25519", "the pin line's key is not canonical base64") from None
    if len(blob) != 51 or blob != _ed25519_blob(blob[19:]):
        raise SshAgentRefused("key_not_ed25519", "the pin line's blob is not one plain ssh-ed25519 key")
    return blob[19:]


@dataclass(init=False, eq=False, repr=False)
class SshAgentKey(_PinnedKey):
    """A plain ``ssh-ed25519`` key held in an ssh-agent (RFC 9987), reached over its Unix socket.

    ``public`` is the pin, given by the caller and never discovered from the agent: an ``Ed25519PublicKey`` or one
    OpenSSH public key line. ``socket`` is the agent's socket path, or ``None`` for ``SSH_AUTH_SOCK``, read once here.
    ``timeout`` (seconds, above 0 and at most 600) bounds each call as a whole, on ``clock``'s monotonic time.

    The constructor asks the agent for its identities and refuses unless the pinned key's blob is listed. Each
    ``sign`` opens one connection and sends one request with flags 0; the answer must be one ssh-ed25519 signature of
    exactly 64 bytes that verifies over exactly the data under the pin. Every refusal is ``SshAgentRefused``. Other key
    types (RSA, ECDSA, the ``sk-`` security key types, Ed448, certificates) are refused before anything is sent.

    The signature claims that a holder of the key's agent signed. It says nothing of who was present or whether anyone
    confirmed the request (docs/key-custody.md).
    """

    socket: str
    timeout: float
    clock: Clock

    def __init__(self, public: Any, socket: Any = None, timeout: Any = 10.0, clock: Any = _SYSTEM_CLOCK) -> None:
        raw = _ssh_pin(public)
        if socket is not None and (not isinstance(socket, str) or not socket):
            raise SshAgentRefused("argument_invalid", "socket is a non-empty str, or None for SSH_AUTH_SOCK")
        if not _timeout_ok(timeout):
            raise SshAgentRefused("argument_invalid", f"timeout is a number of seconds above 0 and at most "
                                                      f"{SSH_AGENT_TIMEOUT_MAX_S}")
        if not isinstance(clock, Clock):
            raise SshAgentRefused("argument_invalid", "clock is a probity_records.clock.Clock")
        if socket is None:
            socket = os.environ.get("SSH_AUTH_SOCK") or None
            if socket is None:
                raise SshAgentRefused("agent_unreachable", "no socket given and SSH_AUTH_SOCK is unset or empty")
        self.socket, self.timeout, self.clock = socket, timeout, clock
        self._public = Ed25519PublicKey.from_public_bytes(raw)
        self._blob = _ed25519_blob(raw)
        self._timeout_ns = round(timeout * NS_PER_S)
        answer = _Frame(self._call(bytes([_SSH_AGENTC_REQUEST_IDENTITIES]), "the identities answer"),
                        "the identities answer")
        if answer.data[0] != _SSH_AGENT_IDENTITIES_ANSWER:
            raise SshAgentRefused("agent_refused", f"the agent answered type {answer.data[0]} to a request for "
                                                   "its identities")
        answer.at = 1
        count = answer.uint32()
        if count > SSH_AGENT_IDENTITIES_MAX:
            raise SshAgentRefused("response_malformed", f"the agent lists more than {SSH_AGENT_IDENTITIES_MAX} keys")
        listed = []
        for _ in range(count):
            listed.append(answer.string())
            answer.string()  # the comment: framing only, never read
        answer.end()
        if self._blob not in listed:
            raise SshAgentRefused("key_absent", "the agent does not hold the pinned ssh-ed25519 key")

    @property
    def provenance(self) -> Mapping[str, Any]:
        digest = base64.b64encode(hashlib.sha256(self._blob).digest()).decode("ascii").rstrip("=")
        return {"backend": "ssh-agent", "key": f"SHA256:{digest}"}

    def sign(self, data: bytes) -> bytes:
        if type(data) is not bytes:
            raise SshAgentRefused("argument_invalid", f"data is bytes, not {type(data).__name__}")
        if len(data) > SSH_AGENT_DATA_MAX:
            raise SshAgentRefused("message_too_large", f"an agent signs at most {SSH_AGENT_DATA_MAX} bytes; this "
                                                       f"message is {len(data)}")
        request = bytes([_SSH_AGENTC_SIGN_REQUEST]) + _sstr(self._blob) + _sstr(data) + bytes(4)
        answer = _Frame(self._call(request, "the sign answer"), "the sign answer")
        if answer.data[0] != _SSH_AGENT_SIGN_RESPONSE:
            raise SshAgentRefused("agent_refused", f"the agent answered type {answer.data[0]} to the sign request")
        answer.at = 1
        inner = _Frame(answer.string(), "the signature blob")
        answer.end()
        if inner.string() != _SSH_ED25519:
            raise SshAgentRefused("response_malformed", "the signature is not named exactly ssh-ed25519")
        signature = inner.string()
        if len(signature) != 64:
            raise SshAgentRefused("response_malformed", f"an ssh-ed25519 signature is 64 bytes, not {len(signature)}")
        inner.end()
        try:
            return self._checked(data, lambda: signature)
        except SigningError:
            raise SshAgentRefused("signature_unverified", "the pinned key does not accept the agent's signature over "
                                                          "the data sent") from None

    def _call(self, message: bytes, what: str) -> bytes:
        """One connection, one request, one whole answer, inside one deadline from the injected clock. The answer's
        body is returned: at least the type byte, at most SSH_AGENT_MAX_LEN bytes."""
        deadline = self.clock.monotonic() + self._timeout_ns

        def budget(conn: _socket.socket) -> None:
            left = deadline - self.clock.monotonic()
            if left <= 0:
                raise TimeoutError
            conn.settimeout(left / NS_PER_S)

        def read(conn: _socket.socket, n: int) -> bytes:
            got = bytearray()
            while len(got) < n:
                budget(conn)
                chunk = conn.recv(min(n - len(got), 65536))
                if not chunk:
                    raise ConnectionError("the agent closed the connection")
                got += chunk
            return bytes(got)

        try:
            with _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM) as conn:
                budget(conn)
                conn.connect(self.socket)
                budget(conn)
                conn.sendall(_sstr(message))
                length = int.from_bytes(read(conn, 4), "big")
                if not 1 <= length <= SSH_AGENT_MAX_LEN:
                    raise SshAgentRefused("response_malformed", f"{what} has a length of {length}, outside 1 to "
                                                                f"{SSH_AGENT_MAX_LEN}")
                return read(conn, length)
        except SshAgentRefused:
            raise
        except TimeoutError:
            raise SshAgentRefused("agent_unreachable", f"no whole answer within {self.timeout} s") from None
        except (OSError, ValueError) as exc:
            raise SshAgentRefused("agent_unreachable", f"the agent's socket failed: {type(exc).__name__}") from None


def _ts(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


_PRINTABLE = frozenset(chr(c) for c in range(0x21, 0x7F))


def scope_problem(hierarchy: Any, custody: Any, tenant: Any, window_s: Any) -> str | None:
    """The refusal code for a scope a root may not certify, or ``None``. The same checks run at issuance and in every
    reader, in this order, so the TypeScript twin names the same first problem."""
    if not isinstance(hierarchy, str) or hierarchy not in HIERARCHIES:
        return "delegation_hierarchy_invalid"
    if not isinstance(custody, str) or custody not in CUSTODIES:
        return "delegation_custody_invalid"
    if hierarchy == "record" and custody == "customer":
        return "delegation_record_root_customer_custody"
    if not isinstance(tenant, str) or not 1 <= len(tenant) <= TENANT_MAX or not set(tenant) <= _PRINTABLE:
        return "delegation_tenant_invalid"
    if type(window_s) is not int or not 1 <= window_s <= WINDOW_MAX_S:
        return "delegation_window_invalid"
    return None


@dataclass(frozen=True)
class DelegationScope:
    """What a root certifies a window key for: one hierarchy, the root's custody, one tenant, the declared window.

    ``hierarchy`` is ``identity``, ``authority`` or ``record`` (three disjoint hierarchies); ``custody`` is who holds the
    root (``ours``, ``customer`` or ``custodian``; a record root is never ``customer``); ``tenant`` is printable ASCII,
    1 to 256 characters; ``window_s`` is the deployment's declared window in whole seconds, and a certificate's
    [notBefore, notAfter) is never longer. ``ValueError`` names the first problem."""

    hierarchy: str
    custody: str
    tenant: str
    window_s: int

    def __post_init__(self) -> None:
        problem = scope_problem(self.hierarchy, self.custody, self.tenant, self.window_s)
        if problem is not None:
            raise ValueError(problem)

    def members(self) -> dict[str, Any]:
        """The scope as the certificate body states it."""
        return {"custody": self.custody, "hierarchy": self.hierarchy, "tenant": self.tenant, "windowS": self.window_s}


@dataclass
class DelegatedKey:
    """A session key held only in this process's memory, certified by ``root`` for one scope and one window.

    ``key_id`` is the session key's; ``certificate`` is what a verifier needs, with the root's public
    key pinned, to accept the session key (``verify_delegation``).
    """

    root: SigningKey
    certificate: dict[str, Any]
    _key: Ed25519PrivateKey = field(repr=False)

    @property
    def public(self) -> Ed25519PublicKey:
        return self._key.public_key()

    @property
    def key_id(self) -> str:
        return key_id(self.public)

    @property
    def provenance(self) -> Mapping[str, Any]:
        body = self.certificate["body"]
        return {"backend": "delegated", "notAfter": body["notAfter"], "root": dict(self.root.provenance),
                "rootKeyId": body["rootKeyId"]}

    def public_pem(self) -> bytes:
        return self.public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)


def delegate(root: SigningKey, scope: DelegationScope, *, now: datetime,
             lifetime: timedelta | None = None) -> DelegatedKey:
    """A fresh session key and the root's signed ``probity-key-delegation/v2`` certificate for it, valid in
    [now, now + lifetime); ``lifetime`` defaults to the scope's declared window and may not exceed it."""
    if lifetime is None:
        try:
            life = timedelta(seconds=scope.window_s)
        except OverflowError:  # a declared window past what a timedelta holds names no default lifetime
            raise SigningError(f"a declared window of {scope.window_s} s needs an explicit lifetime") from None
    else:
        life = lifetime
    if not 0 < life // _MICROSECOND <= scope.window_s * MICROS_PER_S:  # integers: a window may exceed a timedelta
        raise SigningError(f"a delegation lives more than 0 s and at most its declared window of {scope.window_s} s")
    try:
        not_after = now + life
    except OverflowError:
        raise SigningError("a delegation ends after the last instant the timestamp grammar can state") from None
    session = Ed25519PrivateKey.generate()
    body = {"format": DELEGATION_FORMAT, **scope.members(), "notAfter": _ts(not_after), "notBefore": _ts(now),
            "rootKeyId": root.key_id, "rootProvenance": dict(root.provenance),
            "sessionKey": _b64(session.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))}
    problem = _body_problem(body)
    if problem is not None:  # a root provenance that is not a JSON object, or a window rounded to nothing
        raise SigningError(problem)
    sig = root.sign(DELEGATION_DOMAIN + canonical(body))
    try:
        root.public.verify(sig, DELEGATION_DOMAIN + canonical(body))
    except InvalidSignature as exc:
        raise SigningError("the root signed the delegation with a key it does not name") from exc
    return DelegatedKey(root, {"body": body, "sig": _b64(sig)}, session)


@dataclass(frozen=True)
class Delegation:
    """A verified delegation: the session key, its scope, its window, and the root key that certified it."""

    session: Ed25519PublicKey
    session_key_id: str
    root_key_id: str
    scope: DelegationScope
    not_before: str
    not_after: str

    def covers(self, at: str) -> bool:
        """Whether an instant ``at`` (RFC 3339 with an offset) falls in the half-open window [notBefore, notAfter):
        an instant at notAfter is outside (TERMS "Validity window")."""
        try:
            moment = _instant(at)
        except ValueError:
            return False
        return _instant(self.not_before) <= moment < _instant(self.not_after)


def _utc(text: Any) -> datetime:
    """A certificate time: the shared timestamp grammar, in UTC (``Z``)."""
    if not isinstance(text, str) or not text.endswith("Z"):
        raise ValueError("delegation_time_invalid")
    try:
        return _instant(text)
    except ValueError:
        raise ValueError("delegation_time_invalid") from None


def _body_problem(body: Mapping[str, Any]) -> str | None:
    """The first refusal code for a v2 body's content, in the order both readers check it; ``None`` when it holds."""
    if set(body) != DELEGATION_MEMBERS:
        return "delegation_members_invalid"
    problem = scope_problem(body["hierarchy"], body["custody"], body["tenant"], body["windowS"])
    if problem is not None:
        return problem
    try:
        start, end = _utc(body["notBefore"]), _utc(body["notAfter"])
    except ValueError as exc:
        return str(exc)
    if end <= start:
        return "delegation_window_empty"
    if (end - start) // _MICROSECOND > body["windowS"] * MICROS_PER_S:  # integers: windowS may exceed a timedelta
        return "delegation_window_exceeds_declared"
    if not isinstance(body["rootProvenance"], Mapping):
        return "delegation_root_provenance_invalid"
    try:
        _raw_public(unb64(body["sessionKey"]))
    except (ValueError, SigningError):
        return "delegation_session_key_invalid"
    if not isinstance(body["rootKeyId"], str):
        return "delegation_root_key_id_mismatch"
    return None


def verify_session_key(certificate: Any, roots: list[Ed25519PublicKey], hierarchy: str) -> Delegation:
    """``verify_delegation``, and the certificate must name ``hierarchy``: the three hierarchies are disjoint, so a
    window key certified in one is never read as a key of another (docs/key-delegation.md). Every reader that accepts
    a session key as a signer calls this with the hierarchy of what the key signs (``record`` for a journal line or a
    record, ``authority`` for a permit), never ``verify_delegation`` alone. ``ValueError`` names the first refusal."""
    if hierarchy not in HIERARCHIES:
        raise ValueError("delegation_hierarchy_invalid")
    delegation = verify_delegation(certificate, roots)
    if delegation.scope.hierarchy != hierarchy:
        raise ValueError(f"delegation_hierarchy_not_{hierarchy}")
    return delegation


def verify_delegation(certificate: Any, roots: list[Ed25519PublicKey]) -> Delegation:
    """The delegation when one pinned root signed a well-formed v2 certificate; ``ValueError`` naming the first
    refusal otherwise. Nothing in the certificate selects its root: every pinned root is tried. A v1 certificate is
    refused (``delegation_format_retired``)."""
    if not isinstance(certificate, Mapping) or not isinstance(certificate.get("body"), Mapping) \
            or set(certificate) != {"body", "sig"}:
        raise ValueError("delegation_shape")
    body = dict(certificate["body"])
    if body.get("format") in RETIRED_DELEGATION_FORMATS:
        raise ValueError("delegation_format_retired")
    if body.get("format") != DELEGATION_FORMAT:
        raise ValueError("delegation_format_unknown")
    problem = _body_problem(body)
    if problem is not None:
        raise ValueError(problem)
    try:
        sig = unb64(certificate["sig"])
    except ValueError:
        raise ValueError("delegation_shape") from None
    message = DELEGATION_DOMAIN + canonical(body)
    for root in roots:
        try:
            root.verify(sig, message)
        except InvalidSignature:
            continue
        if key_id(root) != body["rootKeyId"]:
            raise ValueError("delegation_root_key_id_mismatch")
        session = _raw_public(unb64(body["sessionKey"]))
        scope = DelegationScope(body["hierarchy"], body["custody"], body["tenant"], body["windowS"])
        return Delegation(session, key_id(session), body["rootKeyId"], scope, body["notBefore"], body["notAfter"])
    raise ValueError("delegation_unverified")
