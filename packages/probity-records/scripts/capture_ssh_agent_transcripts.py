"""Write vectors/ssh_agent/transcripts.json: what a real OpenSSH ssh-agent answers to sign requests, for the census.

Starts its own ``ssh-agent -D`` on a private socket (never the host's ``SSH_AUTH_SOCK``), loads the RFC 8032 section 7.1
TEST 1 key into it, and sends one SSH_AGENTC_SIGN_REQUEST (RFC 9987 section 5.6) over the DSSE PAE of every record of
``vectors/shared/authority.json`` and ``exceptions.json``. Then two requests the agent refuses: one for a key it does
not hold, and one after SSH_AGENTC_LOCK (RFC 9987 section 5.7) locked it. Each case keeps the request and the answer
bytes exactly as they crossed the socket. ``vector.json`` and ``transcripts.json`` are then summed into ``SHA256SUMS``.

The file holds sign requests and answers only: no identities answer, socket path, user or host name.

The capture date is an argument, so the script reads no clock and a rerun on a later day writes the same bytes.

Run from packages/probity-records:  uv run python scripts/capture_ssh_agent_transcripts.py YYYY-MM-DD
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from datetime import date
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))  # the real agent's start and stop live with the tests that also use them

from fake_ssh_agent import LOCK, SIGN_REQUEST, RealAgent, blob, sstr
from probity_records.core import pae, unb64

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")  # RFC 8032 7.1 TEST 1
OUT = ROOT / "vectors" / "ssh_agent"
SOURCES = ("authority.json", "exceptions.json")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def signed_bytes(record: str) -> bytes:
    """The PAE a record's envelope signs; a vector record that is no envelope (an unsigned statement) is signed as its
    own UTF-8 text, so every record of the files is one case."""
    envelope = json.loads(record)
    if isinstance(envelope.get("payloadType"), str) and isinstance(envelope.get("payload"), str):
        return pae(envelope["payloadType"], unb64(envelope["payload"]))
    return record.encode("utf-8")


def _request(key_blob: bytes, data: bytes) -> bytes:
    return bytes([SIGN_REQUEST]) + sstr(key_blob) + sstr(data) + (0).to_bytes(4, "big")


def main(captured: str) -> int:
    date.fromisoformat(captured)  # a plain YYYY-MM-DD, or this raises
    seed_key = Ed25519PrivateKey.from_private_bytes(SEED)
    seed_blob = blob(seed_key.public_key())
    absent_blob = blob(Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"absent").digest()).public_key())
    cases = []
    with RealAgent() as agent:
        version = agent.version()

        def case(case_id: str, request: bytes) -> None:
            cases.append({"id": case_id, "request": _b64(request), "response": _b64(agent.call(request)),
                          "agent": version, "captured": captured})

        agent.add(seed_key)
        for name in SOURCES:
            for vector in json.loads((ROOT / "vectors" / "shared" / name).read_text(encoding="utf-8")):
                case(f"{name.removesuffix('.json')}/{vector['id']}", _request(seed_blob, signed_bytes(vector["record"])))
        case("refused/key-absent", _request(absent_blob, b"a key the agent does not hold"))
        locked = agent.call(bytes([LOCK]) + sstr(b"census-lock"))
        assert locked[4] == 6, locked  # SSH_AGENT_SUCCESS
        case("refused/agent-locked", _request(seed_blob, b"a request to a locked agent"))
    doc = {"what": "SSH_AGENTC_SIGN_REQUEST bodies and the framed answers (uint32 length, then the message) a real "
                   "OpenSSH ssh-agent returned, in base64",
           "seed": "RFC 8032 section 7.1 TEST 1 SECRET KEY", "seed_hex": SEED.hex(), "cases": cases}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "transcripts.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    sums = "".join(f"{hashlib.sha256((OUT / f).read_bytes()).hexdigest()}  {f}\n"
                   for f in ("transcripts.json", "vector.json"))
    (OUT / "SHA256SUMS").write_text(sums, encoding="utf-8")
    print(f"{len(cases)} cases from {version}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: capture_ssh_agent_transcripts.py YYYY-MM-DD (the capture date)")
    raise SystemExit(main(sys.argv[1]))
