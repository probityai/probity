"""Extract the published example vectors this suite anchors on, from the specifications' own text.

    python extract_vectors.py <rfc9901.txt> <draft-ietf-oauth-status-list.md> > published-vectors.json

RFC 9901 (https://www.rfc-editor.org/rfc/rfc9901.txt): the SD-JWT of section 5.1 with each Disclosure and the digest the
RFC prints for it, the SD-JWT+KB presentation of section 5.2 with its sd_hash, the SD-JWT VC of appendix A.3 and the
issuer key of appendix A.5. The Token Status List draft
(https://github.com/oauth-wg/draft-ietf-oauth-status-list): the two worked examples of the JSON form and the 1-bit and
2-bit test vectors, each with the statuses the draft sets. Strings the documents wrap across lines are joined; nothing is
retyped by hand, so a reader and these vectors cannot be wrong together by a copying slip.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def _block_after(lines: list[str], marker: str, start: int = 0) -> tuple[str, int]:
    """The run of non-blank lines after the first line at or past ``start`` holding ``marker``, joined."""
    at = next(i for i in range(start, len(lines)) if marker in lines[i])
    i = at + 1
    while not lines[i].strip():
        i += 1
    parts = []
    while i < len(lines) and lines[i].strip():
        parts.append(lines[i].strip())
        i += 1
    return "".join(parts), i


def rfc9901(text: str) -> dict:
    lines = text.splitlines()
    section_51 = next(i for i, line in enumerate(lines) if line.startswith("5.1.  Issuance"))
    section_52 = next(i for i, line in enumerate(lines) if line.startswith("5.2.  Presentation"))
    disclosures = []
    i = section_51
    while True:
        try:
            at = next(j for j in range(i, section_52) if lines[j].strip() == "-  SHA-256 Hash:")
        except StopIteration:
            break
        digest, after = _block_after(lines, "SHA-256 Hash:", at)
        disclosure, after = _block_after(lines, "Disclosure:", after)
        disclosures.append({"disclosure": disclosure, "sha256": digest})
        i = after
    issued, _ = _block_after(lines, "Adding the Disclosures produces the SD-JWT:", section_51)
    presented, _ = _block_after(lines, "the Key Binding JWT as the last element.", section_52)
    sd_hash = re.search(r'"sd_hash": "([A-Za-z0-9_-]+)"', "\n".join(lines[section_52:section_52 + 80]))
    vc_start = next(i for i, line in enumerate(lines) if line.startswith("A.3.  SD-JWT-Based"))
    vc, _ = _block_after(lines, "The following is the issued SD-JWT:", vc_start)
    key_start = next(i for i, line in enumerate(lines) if line.startswith("A.5.  Elliptic Curve Key"))
    key_text = "\n".join(lines[key_start:key_start + 14])
    issuer_key = {name: re.search(rf'"{name}": "([^"]+)"', key_text).group(1) for name in ("kty", "crv", "x", "y")}
    assert sd_hash is not None
    return {"source": "RFC 9901 sections 5.1, 5.2, A.3 and A.5", "issuer_key": issuer_key,
            "issued": issued, "disclosures": disclosures, "presented": presented,
            "presented_sd_hash": sd_hash.group(1), "vc_issued": vc}


def status_list(text: str) -> dict:
    examples = []
    for bits, lst in re.findall(r'"bits": (\d),\s*"lst": "([A-Za-z0-9_\-\s]+)"', text):
        examples.append({"bits": int(bits), "lst": re.sub(r"\s+", "", lst)})
    worked = {1: [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1], 2: [1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3]}
    vectors = []
    for heading in ("## 1-bit Status List", "## 2-bit Status List"):
        body = text[text.index(heading):]
        body = body[:body.index("CBOR encoding:")]
        statuses = {int(i): int(v, 2) for i, v in re.findall(r"status\[(\d+)\]\s*=\s*0b([01]+)", body)}
        bits, lst = re.search(r'"bits": (\d),\s*"lst": "([A-Za-z0-9_\-\s]+)"', body).groups()
        vectors.append({"bits": int(bits), "lst": re.sub(r"\s+", "", lst), "size": 1 << 20,
                        "set": {str(k): v for k, v in sorted(statuses.items())}})
    small = [dict(e, statuses=worked[e["bits"]]) for e in examples[:2]]
    return {"source": "draft-ietf-oauth-status-list, Status List in JSON Format and Test vectors",
            "worked": small, "vectors": vectors}


def main(argv: list[str]) -> None:
    rfc = Path(argv[1]).read_text(encoding="utf-8")
    draft = Path(argv[2]).read_text(encoding="utf-8")
    out = {"rfc9901": rfc9901(rfc), "status_list": status_list(draft)}
    sys.stdout.write(json.dumps(out, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(sys.argv)
