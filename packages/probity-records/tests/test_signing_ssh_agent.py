"""``SshAgentKey``: a record signed by an Ed25519 key held in an ssh-agent, judged against the key the caller pinned.

The agent speaks RFC 9987 on a Unix socket. For a plain ssh-ed25519 key its answer to a sign request unwraps
(RFC 8709) to the RFC 8032 signature of exactly the bytes sent, so the DSSE PAE signed through the agent verifies
under any plain Ed25519 verifier. Every pin, argument or answer outside that is ``SshAgentRefused`` naming one reason.

Most tests run against ``fake_ssh_agent.FakeAgent``, which holds real keys and can be told to answer anything. The
real-agent test and the census use OpenSSH's own ``ssh-agent``: started on a private socket by the test, or recorded
by ``scripts/capture_ssh_agent_transcripts.py``. Nothing here reads the host's ``SSH_AUTH_SOCK``.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import json
import math
import os
import random
import socket as socketlib
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fake_ssh_agent import (
    ED25519,
    FAILURE,
    LOCK,
    SIGN_REQUEST,
    FakeAgent,
    RealAgent,
    Reply,
    blob,
    frame,
    identities_answer,
    openssh_line,
    parse_sign_request,
    sign_answer,
    sstr,
)
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from probity_records import signing
from probity_records.authority_vectors import judge
from probity_records.clock import SystemClock
from probity_records.core import _b64, key_id, pae, unb64

PACKAGE = Path(__file__).resolve().parents[1]
VECTORS = PACKAGE / "vectors" / "ssh_agent"
SHARED = PACKAGE / "vectors" / "shared"
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")  # RFC 8032 7.1 TEST 1
SEED_KEY = Ed25519PrivateKey.from_private_bytes(SEED)
PUB = SEED_KEY.public_key()
BLOB = blob(PUB)
LINE = openssh_line(PUB)
DATA_MAX = 262080
AGENT_MAX_LEN = 262144
CLOCK = SystemClock()
REASONS = ("key_not_ed25519", "argument_invalid", "agent_unreachable", "key_absent", "agent_refused",
           "message_too_large", "response_malformed", "signature_unverified")


@pytest.fixture(autouse=True)
def _no_host_agent(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test reaches the host's agent: every case names its own socket."""
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)


@pytest.fixture
def agent() -> Any:
    with FakeAgent([SEED_KEY]) as fake:
        yield fake


def key(fake: FakeAgent, pin: Any = PUB, **kw: Any) -> Any:
    return signing.SshAgentKey(pin, socket=fake.path, **kw)


def refused(reason: str, call: Callable[[], Any]) -> Any:
    """Run ``call``; it must raise ``SshAgentRefused`` naming ``reason`` in the package's form."""
    assert reason in REASONS
    with pytest.raises(signing.SshAgentRefused) as caught:
        call()
    exc = caught.value
    assert isinstance(exc, signing.SigningError)
    assert exc.reason == reason, (exc.reason, str(exc))
    assert exc.code == "SSH_AGENT_REFUSED"
    assert str(exc).startswith(f"ssh_agent_refused: {reason}: ")
    return exc


def other_blob(name: bytes, *parts: bytes) -> bytes:
    return sstr(name) + b"".join(sstr(p) for p in parts)


RAW = PUB.public_bytes(Encoding.Raw, PublicFormat.Raw)
SK_BLOB = other_blob(b"sk-ssh-ed25519@openssh.com", RAW, b"ssh:")
CERT_BLOB = other_blob(b"ssh-ed25519-cert-v01@openssh.com", b"\x00" * 32, RAW, b"\x00" * 8)


def _other_type_lines() -> dict[str, str]:
    rsa_line = openssh_line(rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key())
    ecdsa_line = openssh_line(ec.generate_private_key(ec.SECP256R1()).public_key())
    point = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    sk_ecdsa = other_blob(b"sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", point, b"ssh:")
    ed448 = other_blob(b"ssh-ed448", b"\x01" * 57)
    return {"ssh-rsa": rsa_line, "ecdsa-sha2-nistp256": ecdsa_line,
            "sk-ssh-ed25519@openssh.com": "sk-ssh-ed25519@openssh.com " + _b64(SK_BLOB),
            "sk-ecdsa-sha2-nistp256@openssh.com": "sk-ecdsa-sha2-nistp256@openssh.com " + _b64(sk_ecdsa),
            "ssh-ed448": "ssh-ed448 " + _b64(ed448),
            "ssh-ed25519-cert-v01@openssh.com": "ssh-ed25519-cert-v01@openssh.com " + _b64(CERT_BLOB),
            "ssh-ed25519 naming a cert blob": "ssh-ed25519 " + _b64(CERT_BLOB),
            "ssh-ed25519 naming an sk blob": "ssh-ed25519 " + _b64(SK_BLOB)}


OTHER_TYPE_LINES = _other_type_lines()


# -- encoding-case ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", [b"SSH-ED25519", b"ssh-ed25519\x00", b"sk-ssh-ed25519@openssh.com",
                                  b"ssh-ed25519-cert-v01@openssh.com", b"rsa-sha2-256", b"ssh-ed448", b"ssh-ed2551",
                                  b"", b"ssh-ed25519 "])
def test_an_answer_naming_any_algorithm_but_exactly_ssh_ed25519_is_refused(agent: FakeAgent, name: bytes) -> None:
    k = key(agent)
    assert k.sign(b"m") == SEED_KEY.sign(b"m")
    agent.on_sign = lambda body: sign_answer(SEED_KEY.sign(parse_sign_request(body)[1]), name)
    refused("response_malformed", lambda: k.sign(b"m"))


# -- whitespace-separators ----------------------------------------------------------------------------------------

B64 = LINE.split(" ")[1]
ACCEPTED_LINES = [LINE, LINE + " c", LINE + " a comment with spaces", LINE + "\n", LINE + " user@host\n",
                  LINE + " ~!@#$%^&*()_+{}|:<>?`-=[]\\;',./\""]
REFUSED_LINES = {
    "tab between fields": f"ssh-ed25519\t{B64}",
    "tab before the comment": f"{LINE}\tc",
    "two spaces between fields": f"ssh-ed25519  {B64}",
    "two spaces before the comment": f"{LINE}  c",
    "a leading space": f" {LINE}",
    "a trailing space": f"{LINE} ",
    "a comment ending in a space": f"{LINE} c ",
    "CRLF": f"{LINE}\r\n",
    "a CR": f"{LINE}\r",
    "two final line feeds": f"{LINE}\n\n",
    "a line feed inside": f"ssh-ed25519\n{B64}",
    "a line feed in the comment": f"{LINE} a\nb",
    "a second key line": f"{LINE}\n{LINE}",
    "options in front": f'from="10.0.0.1" {LINE}',
    "restrict in front": f"restrict {LINE}",
    "base64 with an extra pad": f"ssh-ed25519 {B64}=",
    "base64 with a stray low bit": "ssh-ed25519 " + _b64(BLOB + b"\x00")[:-3] + "B==",
    "base64 of the blob with a byte more": "ssh-ed25519 " + _b64(BLOB + b"\x00"),
    "base64 of the blob with a byte less": "ssh-ed25519 " + _b64(BLOB[:-1]),
    "base64url spelling": "ssh-ed25519 " + _b64(other_blob(ED25519, b"\xfb\xff" * 16)).replace("+", "-").replace(
        "/", "_"),
    "a 31-byte key": "ssh-ed25519 " + _b64(other_blob(ED25519, RAW[:31])),
    "a 33-byte key": "ssh-ed25519 " + _b64(other_blob(ED25519, RAW + b"\x00")),
    "upper-case type": f"SSH-ED25519 {B64}",
    "only the type": "ssh-ed25519",
    "only the type and a space": "ssh-ed25519 ",
    "empty": "",
    "a control byte in the comment": f"{LINE} a\x01b",
    "a DEL in the comment": f"{LINE} a\x7fb",
    "non-ASCII in the comment": f"{LINE} café",
    "a lone surrogate in the comment": f"{LINE} a\ud800",
    "a NUL in the comment": f"{LINE} a\x00",
}


@pytest.mark.parametrize("pin", ACCEPTED_LINES, ids=range(len(ACCEPTED_LINES)))
def test_the_pin_line_takes_single_spaces_and_one_final_line_feed(agent: FakeAgent, pin: str) -> None:
    k = key(agent, pin)
    assert k.public.public_bytes(Encoding.Raw, PublicFormat.Raw) == RAW
    assert k.sign(b"m") == SEED_KEY.sign(b"m")
    for case, line in REFUSED_LINES.items():
        before = agent.connections
        exc = refused("key_not_ed25519", lambda line=line: key(agent, line))
        assert agent.connections == before, (case, exc)
    # A non-canonical spelling of the right blob decodes elsewhere; here it is never read as the key.
    with pytest.raises(ValueError):
        unb64(REFUSED_LINES["base64 with a stray low bit"].split(" ")[1])


# -- order-duplicates ---------------------------------------------------------------------------------------------

RSA_BLOB = other_blob(b"ssh-rsa", b"\x01\x00\x01", b"\x00" + b"\xc3" * 256)
ECDSA_BLOB = other_blob(b"ecdsa-sha2-nistp256", b"nistp256", b"\x04" + b"\x11" * 64)


@pytest.mark.parametrize(("listed", "found"), [
    ([RSA_BLOB, ECDSA_BLOB, SK_BLOB, CERT_BLOB, BLOB], True),
    ([BLOB, RSA_BLOB, ECDSA_BLOB, SK_BLOB, CERT_BLOB], True),
    ([SK_BLOB, BLOB, CERT_BLOB], True),
    ([BLOB, BLOB], True),
    ([SK_BLOB], False),
    ([CERT_BLOB], False),
    ([SK_BLOB, CERT_BLOB, RSA_BLOB, ECDSA_BLOB], False),
    ([BLOB[:-1] + bytes([BLOB[-1] ^ 1])], False),
    ([], False),
], ids=["last", "first", "between-sk-and-cert", "twice", "sk-only", "cert-only", "others-only", "one-bit-off", "none"])
def test_the_pinned_blob_is_found_among_others_and_a_same_key_sk_or_cert_blob_never_stands_in(
        agent: FakeAgent, listed: list[bytes], found: bool) -> None:
    agent.on_identities = lambda _body: identities_answer(listed)
    if found:
        assert key(agent).sign(b"m") == SEED_KEY.sign(b"m")
    else:
        refused("key_absent", lambda: key(agent))
        assert agent.sign_requests == []


# -- limits-integer-time ------------------------------------------------------------------------------------------

def _answer(sig: bytes, name: bytes = ED25519, *, inner_tail: bytes = b"", outer_tail: bytes = b"",
            outer_delta: int = 0, name_len: int | None = None, msg_type: int = 14) -> bytes:
    name_part = (len(name) if name_len is None else name_len).to_bytes(4, "big") + name
    inner = name_part + sstr(sig) + inner_tail
    outer = (len(inner) + outer_delta).to_bytes(4, "big") + inner
    return frame(bytes([msg_type]) + outer + outer_tail)


def test_every_length_at_its_limit_is_accepted_and_one_past_it_refused(agent: FakeAgent) -> None:
    k = key(agent, timeout=30)
    data = bytes(random.Random(1).randbytes(DATA_MAX))
    assert k.sign(data) == SEED_KEY.sign(data)
    assert len(agent.sign_requests[-1]) + 4 == AGENT_MAX_LEN + 4  # the request is exactly AGENT_MAX_LEN
    before = agent.connections
    refused("message_too_large", lambda: k.sign(data + b"\x00"))
    assert agent.connections == before

    sig = SEED_KEY.sign(b"m")
    cases = {
        "a 63-byte signature": (_answer(sig[:63]), "response_malformed"),
        "a 65-byte signature": (_answer(sig + b"\x00"), "response_malformed"),
        "a 0-byte signature": (_answer(b""), "response_malformed"),
        "the outer string one past its buffer": (_answer(sig, outer_delta=1), "response_malformed"),
        "the outer string one short of its buffer": (_answer(sig, outer_delta=-1), "response_malformed"),
        "a name length of 0xffffffff": (_answer(sig, name_len=0xFFFFFFFF), "response_malformed"),
        "a name length one past the blob": (_answer(sig, name_len=11 + 68 + 1), "response_malformed"),
        "a byte after the signature": (_answer(sig, inner_tail=b"\x00"), "response_malformed"),
        "a byte after the outer string": (_answer(sig, outer_tail=b"\x00"), "response_malformed"),
        "an answer of length 0": ((0).to_bytes(4, "big"), "response_malformed"),
        "a type byte and no string": (frame(b"\x0e"), "response_malformed"),
        "a type byte and three length bytes": (frame(b"\x0e\x00\x00\x00"), "response_malformed"),
        "an answer of the largest length, refused by type": (frame(bytes([FAILURE]) + bytes(AGENT_MAX_LEN - 1)),
                                                             "agent_refused"),
        "an answer of the largest length, framed wrong": (frame(b"\x0e" + bytes(AGENT_MAX_LEN - 1)),
                                                          "response_malformed"),
    }
    for case, (wire, reason) in cases.items():
        agent.on_sign = lambda _b, wire=wire: wire
        exc = refused(reason, lambda: k.sign(b"m"))
        assert exc.reason == reason, case
    # A length prefix above AGENT_MAX_LEN is refused from the prefix alone: the agent then sends nothing, and the
    # backend does not wait out its 30-second deadline for a body.
    for length in (AGENT_MAX_LEN + 1, 0xFFFFFFFF):
        agent.on_sign = lambda _b, length=length: Reply(length.to_bytes(4, "big"))
        start = CLOCK.monotonic()
        refused("response_malformed", lambda: k.sign(b"m"))
        assert CLOCK.monotonic() - start < 5 * 10**9

    agent.on_sign = None
    many = [other_blob(b"ssh-rsa", i.to_bytes(4, "big")) for i in range(2047)] + [BLOB]
    agent.on_identities = lambda _b: identities_answer(many)
    assert key(agent).sign(b"m") == SEED_KEY.sign(b"m")
    agent.on_identities = lambda _b: identities_answer([*many, BLOB])
    refused("response_malformed", lambda: key(agent))
    for count in (2049, 0xFFFFFFFF):
        agent.on_identities = lambda _b, count=count: frame(b"\x0c" + count.to_bytes(4, "big"))
        refused("response_malformed", lambda: key(agent))
    agent.on_identities = lambda _b: frame(b"\x0c" + (1).to_bytes(4, "big") + sstr(BLOB))  # no comment
    refused("response_malformed", lambda: key(agent))
    agent.on_identities = lambda _b: identities_answer([BLOB])[:-1]  # one byte short of its own length prefix
    refused("agent_unreachable", lambda: key(agent, timeout=0.5))
    agent.on_identities = lambda _b: frame(identities_answer([BLOB])[4:] + b"\x00")  # a byte trailing
    refused("response_malformed", lambda: key(agent))


# -- concurrency-crash --------------------------------------------------------------------------------------------

def test_concurrent_signs_get_their_own_signatures_and_a_dying_agent_is_refused(agent: FakeAgent) -> None:
    k = key(agent)
    delays = random.Random(7)
    lock = threading.Lock()

    def slow(body: bytes) -> Reply:
        with lock:
            delay = delays.uniform(0, 0.3)
        return Reply(agent.correct_sign(body), delay=delay)

    agent.on_sign = slow
    results: dict[int, bytes] = {}
    errors: list[BaseException] = []

    def run(i: int) -> None:
        try:
            results[i] = k.sign(b"message %d" % i)
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors
    assert results == {i: SEED_KEY.sign(b"message %d" % i) for i in range(16)}

    timeout = 0.8
    k = key(agent, timeout=timeout)
    wire = sign_answer(SEED_KEY.sign(b"m"))
    for case, reply in {"closes after half an answer": Reply(wire, mode="half"),
                        "never answers": Reply(mode="hang"),
                        "drips one byte every timeout/4": Reply(wire, mode="drip", every=timeout / 4),
                        "closes before answering": Reply(b"", mode="half")}.items():
        agent.on_sign = lambda _b, reply=reply: reply
        start = CLOCK.monotonic()
        refused("agent_unreachable", lambda: k.sign(b"m"))
        assert CLOCK.monotonic() - start < (timeout + 0.5) * 10**9, case


# -- second-reader ------------------------------------------------------------------------------------------------

def test_a_journal_signed_through_the_agent_verifies_in_both_readers(agent: FakeAgent, tmp_path: Path) -> None:
    from probity_records import Journal, Signer, Trust, verify_journal

    k = key(agent)
    journal = Journal(tmp_path, k, clock=CLOCK)
    journal.append("https://example.test/t", "s", "0" * 64, {"phase": "note"})
    trust = Trust(key_custody={key_id(PUB): "ssh-agent"}, waive_revocation=True)
    out = verify_journal(tmp_path, [k.public_pem()], journal.checkpoint(), trust=trust)
    assert out["verdict"] == "PASS", out["failures"]
    assert verify_journal(tmp_path, [Signer.generate().public_pem()], journal.checkpoint())["verdict"] == "FAIL"

    case = next(c for c in json.loads((SHARED / "authority.json").read_text()) if c["id"] == "RA01")
    envelope = json.loads(case["record"])
    sig = k.sign(pae(envelope["payloadType"], unb64(envelope["payload"])))
    envelope["signatures"] = [{"keyid": key_id(PUB), "sig": _b64(sig)}]
    doc = {**case["trust"], "recordSigners": [k.public_pem().decode()]}
    judged = judge(json.dumps(envelope), case["delegations"], doc)
    # The vector's signer ids belong to its own fixed key. This record is signed by the agent's key, so the signer
    # is the one field that differs, and it must be the agent key's own id; every other field must match.
    assert judged["signer"] == {**case["expected"]["signer"], "keyId": key_id(PUB), "rootKeyId": key_id(PUB)}
    assert {f: v for f, v in judged.items() if f != "signer"} == {f: v for f, v in case["expected"].items() if f != "signer"}
    assert case["expected"]["decision"] == "allow"
    assert judge(case["record"], case["delegations"], doc)["decision"] == "deny"  # the gate's own signature is not it


# -- dependency-failure -------------------------------------------------------------------------------------------

def test_no_agent_a_dead_agent_and_a_refusing_agent_are_each_named(agent: FakeAgent,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    refused("agent_unreachable", lambda: signing.SshAgentKey(PUB))
    monkeypatch.setenv("SSH_AUTH_SOCK", "")
    refused("agent_unreachable", lambda: signing.SshAgentKey(PUB))
    monkeypatch.setenv("SSH_AUTH_SOCK", agent.path)
    k = signing.SshAgentKey(PUB)  # read once, at construction
    monkeypatch.setenv("SSH_AUTH_SOCK", "/nonexistent/socket")
    assert k.sign(b"m") == SEED_KEY.sign(b"m")
    monkeypatch.delenv("SSH_AUTH_SOCK")

    work = tempfile.mkdtemp(prefix="pr-dead-")
    try:
        refused("agent_unreachable", lambda: signing.SshAgentKey(PUB, socket=os.path.join(work, "none")))
        plain = os.path.join(work, "file")
        Path(plain).write_bytes(b"")
        refused("agent_unreachable", lambda: signing.SshAgentKey(PUB, socket=plain))
        bound = os.path.join(work, "s")
        with socketlib.socket(socketlib.AF_UNIX, socketlib.SOCK_STREAM) as s:
            s.bind(bound)  # bound, never listening: connections are refused
            refused("agent_unreachable", lambda: signing.SshAgentKey(PUB, socket=bound))
        refused("agent_unreachable", lambda: signing.SshAgentKey(PUB, socket=work + "/a\x00b"))
        refused("agent_unreachable", lambda: signing.SshAgentKey(PUB, socket="/" + "x" * 200))
    finally:
        __import__("shutil").rmtree(work, ignore_errors=True)

    k = key(agent)
    for code in (FAILURE, 28, 6, 0, 255):
        agent.on_sign = lambda _b, code=code: frame(bytes([code]))
        refused("agent_refused", lambda: k.sign(b"m"))
        agent.on_identities = lambda _b, code=code: frame(bytes([code]))
        refused("agent_refused", lambda: key(agent))
        agent.on_identities = None
    agent.on_sign = None
    agent.keys.clear()  # the key is removed from the agent after construction
    refused("agent_refused", lambda: k.sign(b"m"))
    agent.keys.append(SEED_KEY)
    agent.on_sign = lambda _b: frame(bytes([FAILURE]))  # a locked agent, or a destination-constrained key
    refused("agent_refused", lambda: k.sign(b"m"))
    agent.close()  # the agent goes away
    refused("agent_unreachable", lambda: k.sign(b"m"))


# -- real-corpus-census -------------------------------------------------------------------------------------------

def _sums() -> dict[str, str]:
    out = {}
    for line in (VECTORS / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ")
        out[name] = digest
    return out


def test_census_of_real_agent_transcripts_bounds_the_refused_share(agent: FakeAgent) -> None:
    raw = (VECTORS / "transcripts.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == _sums()["transcripts.json"]
    cases = json.loads(raw)["cases"]
    assert len(cases) >= 100
    k = key(agent)
    accepted, refused_ids = 0, []
    for case in cases:
        request, response = base64.b64decode(case["request"]), base64.b64decode(case["response"])
        assert case["agent"].startswith("OpenSSH_")
        _key_blob, data, flags = parse_sign_request(request)
        assert flags == 0
        agent.on_sign = lambda _b, response=response: response
        before = len(agent.sign_requests)
        if response[4] == 14:
            assert k.sign(data) == SEED_KEY.sign(data), case["id"]
            assert agent.sign_requests[before:] == [request], case["id"]
            accepted += 1
        else:
            refused("agent_refused", lambda data=data: k.sign(data))
            refused_ids.append(case["id"])
    assert accepted >= 100
    assert sorted(refused_ids) == ["refused/agent-locked", "refused/key-absent"]
    assert len(refused_ids) / len(cases) <= 0.05


# -- x-committed-vector -------------------------------------------------------------------------------------------

def test_the_committed_agent_vector_unwraps_to_the_seed_keys_signature(agent: FakeAgent) -> None:
    raw = (VECTORS / "vector.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == _sums()["vector.json"]
    v = json.loads(raw)
    assert bytes.fromhex(v["seed_hex"]) == SEED
    assert bytes.fromhex(v["public_hex"]) == RAW
    assert bytes.fromhex(v["key_blob_hex"]) == BLOB
    data = pae(v["payload_type"], v["payload_utf8"].encode())
    assert bytes.fromhex(v["pae_hex"]) == data
    request = bytes.fromhex(v["request_hex"])
    assert request == bytes([SIGN_REQUEST]) + sstr(BLOB) + sstr(data) + bytes(4)
    response = bytes.fromhex(v["response_hex"])
    agent.on_sign = lambda _b: frame(response)
    sig = key(agent).sign(data)
    assert agent.sign_requests == [request]
    assert sig == bytes.fromhex(v["signature_hex"]) == SEED_KEY.sign(data)
    PUB.verify(sig, data)


# -- x-real-agent-equals-seed-signature ---------------------------------------------------------------------------

def _openssh_probe() -> tuple[bool, str]:
    """B-openssh-agent-signs-raw-ed25519: a fresh agent's signature over 32 random bytes, unwrapped, verifies under
    plain Ed25519. Raises FileNotFoundError naming a missing binary."""
    with RealAgent() as real:
        fresh = Ed25519PrivateKey.generate()
        real.add(fresh)
        data = os.urandom(32)
        answer = real.call(bytes([SIGN_REQUEST]) + sstr(blob(fresh.public_key())) + sstr(data) + bytes(4))
        version = real.version()
    try:
        assert answer[4] == 14
        inner = answer[9:]
        assert inner[:15] == sstr(ED25519) and inner[15:19] == (64).to_bytes(4, "big")
        fresh.public_key().verify(inner[19:83], data)
    except Exception as exc:  # noqa: BLE001 - the behaviour is absent; the detail says how
        return False, f"{version}: {exc!r}"
    return True, version


def test_a_real_openssh_agent_signs_what_the_seed_key_signs() -> None:
    try:
        holds, detail = _openssh_probe()
    except FileNotFoundError as exc:
        pytest.skip(f"B-openssh-agent-signs-raw-ed25519 not measured: {exc.args[0]} is not installed")
    if not holds:
        pytest.skip(f"B-openssh-agent-signs-raw-ed25519 absent on {detail}")
    with RealAgent() as real:
        real.add(SEED_KEY)
        k = signing.SshAgentKey(LINE + " seed\n", socket=real.path)
        count = 0
        for case in json.loads((SHARED / "authority.json").read_text()):
            envelope = json.loads(case["record"])
            if not isinstance(envelope.get("payloadType"), str):
                continue
            data = pae(envelope["payloadType"], unb64(envelope["payload"]))
            assert k.sign(data) == SEED_KEY.sign(data), case["id"]
            count += 1
        assert count >= 70
        data = bytes(DATA_MAX)
        assert k.sign(data) == SEED_KEY.sign(data)


# -- x-key-type-refused-before-send -------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", sorted(OTHER_TYPE_LINES))
def test_every_other_key_type_is_refused_before_the_agent_is_called(agent: FakeAgent, kind: str) -> None:
    refused("key_not_ed25519", lambda: key(agent, OTHER_TYPE_LINES[kind]))
    refused("key_not_ed25519", lambda: key(agent, OTHER_TYPE_LINES[kind] + " comment\n"))
    assert agent.connections == 0
    assert agent.requests == []


# -- x-request-is-exact -------------------------------------------------------------------------------------------

def test_every_request_carries_the_pinned_blob_the_exact_data_and_flags_zero(agent: FakeAgent) -> None:
    k = key(agent)
    assert agent.requests == [bytes([11])]
    messages = [b"", b"\x00", b"m", bytes(range(256)), b"\x00\x00\x00\x00", pae("t", b"p"), b"\xff" * 4096]
    for m in messages:
        assert k.sign(m) == SEED_KEY.sign(m)
    assert agent.sign_requests == [bytes([SIGN_REQUEST]) + sstr(BLOB) + sstr(m) + bytes(4) for m in messages]
    assert agent.connections == 1 + len(messages)  # one connection per call


# -- x-other-key-signature-refused --------------------------------------------------------------------------------

def test_a_well_framed_signature_by_another_key_or_over_other_data_is_refused(agent: FakeAgent) -> None:
    k = key(agent)
    stranger = Ed25519PrivateKey.generate()
    agent.on_sign = lambda body: sign_answer(stranger.sign(parse_sign_request(body)[1]))
    refused("signature_unverified", lambda: k.sign(b"m"))
    agent.on_sign = lambda body: sign_answer(SEED_KEY.sign(parse_sign_request(body)[1] + b"x"))
    refused("signature_unverified", lambda: k.sign(b"m"))
    agent.on_sign = lambda _b: sign_answer(bytes(64))
    refused("signature_unverified", lambda: k.sign(b"m"))


# -- x-provenance-names-no-host -----------------------------------------------------------------------------------

def test_provenance_names_the_fingerprint_and_no_socket_comment_or_host(tmp_path: Path) -> None:
    from probity_records import Journal

    comment = b"probity-test-comment-7f3a"
    with FakeAgent([SEED_KEY]) as fake:
        fake.on_identities = lambda _b: frame(b"\x0c" + (1).to_bytes(4, "big") + sstr(BLOB) + sstr(comment))
        k = key(fake)
        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(BLOB).digest()).decode().rstrip("=")
        assert dict(k.provenance) == {"backend": "ssh-agent", "key": fingerprint}
        journal = Journal(tmp_path, k, clock=CLOCK)
        journal.append("https://example.test/t", "s", "0" * 64, {"phase": "note"})
        checkpoint = json.dumps(journal.checkpoint())
        payload = base64.b64decode(journal.checkpoint()["payload"]).decode()
        assert json.loads(payload)["predicate"]["keyProvenance"] == {"backend": "ssh-agent", "key": fingerprint}
        for text in (json.dumps(dict(k.provenance)), checkpoint, payload):
            for secret in (fake.path, fake.dir, comment.decode(), socketlib.gethostname(), getpass.getuser()):
                assert secret not in text


# -- x-agent-key-as-delegation-root -------------------------------------------------------------------------------

def test_an_agent_key_certifies_a_session_key(agent: FakeAgent) -> None:
    from probity_records.clock import to_datetime

    root = key(agent)
    session = signing.delegate(root, signing.DelegationScope("record", "ours", "t1", 3600), now=to_datetime(CLOCK.now()))
    found = signing.verify_session_key(session.certificate, [PUB], "record")
    assert found.root_key_id == key_id(PUB)
    assert dict(session.provenance)["root"] == dict(root.provenance)
    session.public.verify(session.sign(b"m"), b"m")
    with pytest.raises(ValueError, match="delegation_unverified"):
        signing.verify_session_key(session.certificate, [Ed25519PrivateKey.generate().public_key()], "record")


# -- x-caller-arguments-refused -----------------------------------------------------------------------------------

def test_caller_arguments_of_another_type_or_range_are_refused_before_any_connection(agent: FakeAgent) -> None:
    for timeout in (0, -1, 600.001, math.nan, math.inf, -math.inf, True, False, None, "5", 1j):
        refused("argument_invalid", lambda timeout=timeout: key(agent, timeout=timeout))
    for sock in (b"/tmp/s", Path(agent.path), "", 7):
        refused("argument_invalid", lambda sock=sock: signing.SshAgentKey(PUB, socket=sock))
    for clock in (None, "clock", object()):
        refused("argument_invalid", lambda clock=clock: key(agent, clock=clock))
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for pin in (None, RAW, bytearray(RAW), rsa_key.public_key(), ec.generate_private_key(ec.SECP256R1()).public_key(),
                SEED_KEY, 7, [LINE]):
        refused("key_not_ed25519", lambda pin=pin: key(agent, pin))
    assert agent.connections == 0
    for timeout in (600, 600.0, 1):
        key(agent, timeout=timeout)
    try:  # a deadline this short is a valid argument; the agent may not answer within it, which is not argument_invalid
        key(agent, timeout=1e-9)
    except signing.SshAgentRefused as exc:
        assert exc.reason == "agent_unreachable"
    k = key(agent)
    before = agent.connections
    for data in (bytearray(b"m"), memoryview(b"m"), "m", None, 7, [b"m"]):
        refused("argument_invalid", lambda data=data: k.sign(data))
    assert agent.connections == before


def test_an_int_timeout_too_large_for_a_float_is_argument_invalid(agent: FakeAgent) -> None:
    """Verify r1 F1: math.isfinite converts an int to a float, so an int past the float range escaped the constructor
    as OverflowError. Every such value is the one refusal, before any connection."""
    for timeout in (10**400, -(10**400), 2**1024, 2**1023 * 4, 10**309, 601, -1, 2**64):
        refused("argument_invalid", lambda timeout=timeout: key(agent, timeout=timeout))
    assert agent.connections == 0
    assert agent.requests == []


SMALL_ORDER_Y = [  # y of every point of order 1, 2, 4 and 8 on edwards25519, little-endian, sign bit clear
    (1).to_bytes(32, "little"),
    ((1 << 255) - 20).to_bytes(32, "little"),
    bytes(32),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
]


def _small_order_encodings() -> list[bytes]:
    out = []
    for y in SMALL_ORDER_Y:
        out += [y, y[:31] + bytes([y[31] | 0x80])]  # both signs of x
    p = (1 << 255) - 19
    for y in (p, p + 1):  # non-canonical: y is not below p (it reduces to 0 and 1)
        out.append(y.to_bytes(32, "little"))
    return out


SMALL_ORDER_PINS = _small_order_encodings()


@pytest.mark.parametrize("raw", SMALL_ORDER_PINS, ids=[r.hex()[:12] + "-" + r.hex()[-2:] for r in SMALL_ORDER_PINS])
def test_a_small_order_point_pin_is_refused_at_construction(agent: FakeAgent, raw: bytes) -> None:
    """Verify r1 F3: under the identity point, a fixed 64-byte answer verifies over every message. A small-order point
    (or a non-canonical y) as a pin, as an OpenSSH line or an Ed25519PublicKey, is key_not_ed25519 before any send."""
    line = "ssh-ed25519 " + _b64(sstr(ED25519) + sstr(raw))
    refused("key_not_ed25519", lambda: key(agent, line))
    refused("key_not_ed25519", lambda: key(agent, line + " c\n"))
    refused("key_not_ed25519", lambda: key(agent, Ed25519PublicKey.from_public_bytes(raw)))
    assert agent.connections == 0
    assert agent.requests == []


def test_a_forged_fixed_answer_never_verifies_under_an_accepted_pin(agent: FakeAgent) -> None:
    identity = SMALL_ORDER_Y[0]
    forged = sign_answer(identity + bytes(32))
    with FakeAgent([], listed=[sstr(ED25519) + sstr(identity)]) as hostile:
        hostile.on_sign = lambda _b: forged
        refused("key_not_ed25519", lambda: signing.SshAgentKey(
            "ssh-ed25519 " + _b64(sstr(ED25519) + sstr(identity)), socket=hostile.path))
        assert hostile.connections == 0
    k = key(agent)
    agent.on_sign = lambda _b: forged
    for data in (b"message one", b"another message"):
        refused("signature_unverified", lambda data=data: k.sign(data))


def test_a_locked_agent_is_key_absent_at_construction_and_agent_refused_at_sign(agent: FakeAgent) -> None:
    """Verify r1 F2: a locked OpenSSH agent lists no keys and refuses a sign request. The first is key_absent, as for
    an agent that holds nothing, since nothing on the wire tells locked from empty; the second is the agent's refusal."""
    k = key(agent)
    agent.keys.clear()  # locked: no identities
    agent.on_sign = lambda _b: frame(bytes([FAILURE]))
    refused("key_absent", lambda: key(agent))
    refused("agent_refused", lambda: k.sign(b"m"))


def test_a_real_locked_openssh_agent_gives_the_same_two_reasons() -> None:
    try:
        holds, detail = _openssh_probe()
    except FileNotFoundError as exc:
        pytest.skip(f"B-openssh-agent-signs-raw-ed25519 not measured: {exc.args[0]} is not installed")
    if not holds:
        pytest.skip(f"B-openssh-agent-signs-raw-ed25519 absent on {detail}")
    with RealAgent() as real:
        real.add(SEED_KEY)
        k = signing.SshAgentKey(LINE, socket=real.path)
        assert real.call(bytes([LOCK]) + sstr(b"pw"))[4] == 6  # SSH_AGENT_SUCCESS
        refused("key_absent", lambda: signing.SshAgentKey(LINE, socket=real.path))
        refused("agent_refused", lambda: k.sign(b"m"))


# -- x-members-sign -----------------------------------------------------------------------------------------------

LENGTHS = st.one_of(st.sampled_from([0, 1, 63, 64, 65, 4096, 65536, DATA_MAX - 1, DATA_MAX]),
                    st.integers(0, DATA_MAX))


def _pin_strategy(private: Ed25519PrivateKey) -> Any:
    public = private.public_key()
    return st.sampled_from([public, openssh_line(public), openssh_line(public, "c"),
                            openssh_line(public) + "\n", openssh_line(public, "a b c") + "\n"])


def test_generated_members_sign_and_the_signature_is_the_seed_keys_own() -> None:
    with FakeAgent() as fake:

        @settings(max_examples=120, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        @given(seed=st.binary(min_size=32, max_size=32), length=LENGTHS, fill=st.integers(0, 2**32), data=st.data())
        def run(seed: bytes, length: int, fill: int, data: Any) -> None:
            private = Ed25519PrivateKey.from_private_bytes(seed)
            fake.keys[:] = [private]
            message = random.Random(fill).randbytes(length)
            k = signing.SshAgentKey(data.draw(_pin_strategy(private)), socket=fake.path)
            assert k.sign(message) == private.sign(message)

        run()


# -- x-differential-generated-answers -----------------------------------------------------------------------------

MUTATIONS: dict[str, str] = {
    "member": "",
    "type_failure": "agent_refused", "type_extension_failure": "agent_refused", "type_other": "agent_refused",
    "length_zero": "response_malformed", "length_over": "response_malformed",
    "outer_past": "response_malformed", "outer_short": "response_malformed", "outer_trailing": "response_malformed",
    "name_other": "response_malformed", "name_past": "response_malformed",
    "sig_short": "response_malformed", "sig_long": "response_malformed", "sig_trailing": "response_malformed",
    "sig_other_key": "signature_unverified", "sig_other_data": "signature_unverified",
    "truncated": "agent_unreachable", "no_answer": "agent_unreachable",
    "pin_other_type": "key_not_ed25519",
}
OTHER_NAMES = [b"SSH-ED25519", b"ssh-ed25519\x00", b"sk-ssh-ed25519@openssh.com", b"ssh-ed25519-cert-v01@openssh.com",
               b"rsa-sha2-256", b"ssh-ed448", b"ecdsa-sha2-nistp256", b""]


def _mutated(label: str, private: Ed25519PrivateKey, message: bytes, draw: Any) -> Reply:
    sig = private.sign(message)
    if label == "member":
        return Reply(_answer(sig))
    if label == "type_failure":
        return Reply(frame(bytes([FAILURE])))
    if label == "type_extension_failure":
        return Reply(frame(bytes([28])))
    if label == "type_other":
        kind = draw(st.integers(0, 255).filter(lambda t: t != 14))
        return Reply(_answer(sig, msg_type=kind))
    if label == "length_zero":
        return Reply(bytes(4))
    if label == "length_over":
        return Reply(draw(st.integers(AGENT_MAX_LEN + 1, 2**32 - 1)).to_bytes(4, "big"))
    if label == "outer_past":
        return Reply(_answer(sig, outer_delta=draw(st.integers(1, 2**16))))
    if label == "outer_short":
        return Reply(_answer(sig, outer_delta=-draw(st.integers(1, 83))))
    if label == "outer_trailing":
        return Reply(_answer(sig, outer_tail=draw(st.binary(min_size=1, max_size=8))))
    if label == "name_other":
        return Reply(_answer(sig, draw(st.sampled_from(OTHER_NAMES))))
    if label == "name_past":
        return Reply(_answer(sig, name_len=draw(st.integers(80, 2**32 - 1))))
    if label == "sig_short":
        return Reply(_answer(sig[: draw(st.integers(0, 63))]))
    if label == "sig_long":
        return Reply(_answer(sig + draw(st.binary(min_size=1, max_size=8))))
    if label == "sig_trailing":
        return Reply(_answer(sig, inner_tail=draw(st.binary(min_size=1, max_size=8))))
    if label == "sig_other_key":
        return Reply(_answer(Ed25519PrivateKey.generate().sign(message)))
    if label == "sig_other_data":
        return Reply(_answer(private.sign(message + b"\x00")))
    if label == "truncated":
        return Reply(_answer(sig), mode="half")
    assert label == "no_answer"
    return Reply(mode="hang")


def test_generated_agent_answers_split_into_signed_and_refused_by_construction() -> None:
    seen: set[str] = set()
    with FakeAgent() as fake:

        @settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])
        @given(seed=st.binary(min_size=32, max_size=32), length=st.sampled_from([0, 1, 64, 1000, DATA_MAX]),
               label=st.sampled_from(sorted(MUTATIONS)), data=st.data())
        def run(seed: bytes, length: int, label: str, data: Any) -> None:
            private = Ed25519PrivateKey.from_private_bytes(seed)
            fake.keys[:] = [private]
            fake.on_sign = None
            message = bytes(length)
            seen.add(label)
            if label == "pin_other_type":
                pin = data.draw(st.sampled_from(sorted(OTHER_TYPE_LINES.values())))
                before = fake.connections
                refused("key_not_ed25519", lambda: signing.SshAgentKey(pin, socket=fake.path))
                assert fake.connections == before
                return
            k = signing.SshAgentKey(data.draw(_pin_strategy(private)), socket=fake.path, timeout=0.4)
            reply = _mutated(label, private, message, data.draw)
            fake.on_sign = lambda _b: reply
            if label == "member":
                sig = k.sign(message)
                assert sig == private.sign(message)
                private.public_key().verify(sig, message)
            else:
                refused(MUTATIONS[label], lambda: k.sign(message))

        run()
    assert "member" in seen and seen - {"member"}, seen
