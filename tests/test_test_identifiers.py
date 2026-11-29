"""A test names an identifier under our hosts only when the identifier is real or a listed negative vector.

``packages/probity-records/tests/test_journal_loss.py`` once named ``predicate/v1/test-step`` under the
agent-evidence-vectors identifier host, a type no registry defines. The
identifier gate in agent-evidence-vectors scans this tree, found a URI that returns 404, and failed every vectors merge
group. A fixture that needs a type of its own takes it under ``https://example.invalid/``, which never resolves and
never collides with a real one.

So every identifier a test file names under ``https://probityai.github.io/`` or ``https://probityai.org/`` (in plain
text or inside a base64 ``payload``) must be named by a tracked file outside the test directories, which means a
package emits, reads or documents it, or be listed in ``tests/test-identifiers.txt``. That listing holds the registered
types only tests name and the negative vectors agent-evidence-vectors keeps in ``spec/identifiers-unresolved.txt``.
The listing is itself a tracked file the vectors gate reads, so an entry that is neither registered nor a listed
negative vector fails that gate: this test catches an invented identifier where it is written, and the gate keeps the
listing honest.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import subprocess
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
LISTING = "tests/test-identifiers.txt"
HOSTS = ("probityai.github.io", "probityai.org")
CANONICAL_HOST = HOSTS[0]
FAMILIES = ("predicate", "contract", "schema", "evaluator", "verifiers")
SITES = ("agent-evidence-vectors", "agent-evidence-observer", "agent-evidence", "probity")
SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]*"
# The same pattern the vectors gate (scripts/identifier-pages-gate.py) reads, so the two agree on what an
# identifier is.
URI_RE = re.compile(
    "https://(?:" + "|".join(re.escape(h) for h in HOSTS) + ")"
    + "/(?:" + "|".join(SITES) + ")/(?:" + "|".join(FAMILIES) + ")"
    + "(?:/" + SEGMENT + ")+"
)
PAYLOAD_RE = re.compile(r'"payload"\s*:\s*"([A-Za-z0-9+/=]+)"')
TEST_DIRS = {"tests", "test", "__tests__", "testdata"}


def is_test_path(rel: str) -> bool:
    """True for a file a test suite owns: under a test directory, or a test module by its name."""
    path = PurePosixPath(rel)
    if any(part in TEST_DIRS or part.startswith("tests_") for part in path.parts[:-1]):
        return True
    name = path.name
    return name.startswith("test_") or name.endswith(("_test.py", "_test.go")) or ".test." in name


def canonical(uri: str) -> str:
    """Drop the punctuation a sentence leaves after a URI and read both hosts as one."""
    uri = uri.rstrip(".-_")
    for host in HOSTS[1:]:
        uri = uri.replace(f"https://{host}/", f"https://{CANONICAL_HOST}/", 1)
    return uri


def identifiers_in(text: str, *, json_payloads: bool) -> set[str]:
    """Every identifier a text names, in plain text and, for a JSON document, inside each base64 payload."""
    found = {canonical(u) for u in URI_RE.findall(text)}
    if json_payloads:
        for payload in PAYLOAD_RE.findall(text):
            try:
                decoded = base64.b64decode(payload, validate=True).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                continue
            found |= {canonical(u) for u in URI_RE.findall(decoded)}
    return found


def listed(text: str) -> set[str]:
    """The identifiers the listing names, one per line; ``#`` starts a comment."""
    out = set()
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip()
        if entry:
            out.add(canonical(entry))
    return out


def problems(files: dict[str, str], listing: set[str]) -> list[str]:
    """Every identifier a test file names that nothing real stands behind, and every listing line that is stale.

    ``files`` maps a tracked path to its text. An identifier in a test file passes when a non-test file names it
    too, or when the listing holds it; a listing line must be named by a test and by no non-test file.
    """
    in_tests: dict[str, list[str]] = {}
    shipped: set[str] = set()
    for rel, text in files.items():
        if rel == LISTING:
            continue
        found = identifiers_in(text, json_payloads=rel.endswith((".json", ".jsonl")))
        if is_test_path(rel):
            for uri in found:
                in_tests.setdefault(uri, []).append(rel)
        else:
            shipped |= found
    out = [
        f"{uri} is named by {', '.join(sorted(where)[:3])} and by no shipped file; a fixture type goes under "
        f"https://example.invalid/, and a registered type or negative vector only tests name goes in {LISTING}"
        for uri, where in sorted(in_tests.items())
        if uri not in shipped and uri not in listing
    ]
    out += [f"{uri} is in {LISTING} but no test names it; delete the line" for uri in sorted(listing - set(in_tests))]
    out += [
        f"{uri} is in {LISTING} but a shipped file names it already; delete the line"
        for uri in sorted(listing & shipped)
    ]
    return out


def tracked_texts(root: Path) -> dict[str, str]:
    """The text of every tracked file that names one of our hosts at all, or carries a payload."""
    named = subprocess.run(
        ["git", "-C", str(root), "grep", "-I", "-l", "-z", "-E", "probityai\\.(github\\.io|org)/|\"payload\""],
        capture_output=True,
        check=False,
    )
    # git grep exits 1 when nothing matches; anything above that is a failed search, never an empty tree.
    assert named.returncode in (0, 1), named.stderr.decode("utf-8", "replace")
    out = {}
    for rel in named.stdout.decode("utf-8").split("\0"):
        if rel:
            out[rel] = (root / rel).read_text(encoding="utf-8", errors="replace")
    return out


def test_every_identifier_a_test_names_is_real_or_listed() -> None:
    files = tracked_texts(ROOT)
    found = problems(files, listed((ROOT / LISTING).read_text(encoding="utf-8")))
    assert not found, "\n".join(found)


def test_the_tree_scan_reads_test_identifiers_at_all() -> None:
    files = tracked_texts(ROOT)
    assert any(is_test_path(rel) and identifiers_in(text, json_payloads=True) for rel, text in files.items())


# Built from two parts so that this file does not itself name the invented type it tests with: the vectors gate
# reads every tracked file here, this one included.
INVENTED = "https://probityai.github.io/agent-evidence-vectors/" + "predicate/v1/test-step"


def test_an_invented_type_in_a_test_is_refused() -> None:
    found = problems({"packages/x/tests/test_a.py": f'STEP = "{INVENTED}"\n'}, set())
    assert len(found) == 1
    assert INVENTED in found[0]
    assert "example.invalid" in found[0]


def test_the_new_host_spelling_of_an_invented_type_is_refused_too() -> None:
    other = INVENTED.replace("probityai.github.io", "probityai.org")
    found = problems({"node/x/test/a.test.ts": f"const t = '{other}';\n"}, set())
    assert found and INVENTED in found[0]


def test_an_invented_type_inside_a_signed_payload_is_refused() -> None:
    payload = base64.b64encode(json.dumps({"predicateType": INVENTED}).encode()).decode()
    found = problems({"packages/x/tests/data/case.json": json.dumps({"payload": payload})}, set())
    assert found and INVENTED in found[0]


def test_a_fixture_type_under_example_invalid_passes() -> None:
    text = 'STEP = "https://example.invalid/predicate/v1/test-step"\n'
    assert problems({"packages/x/tests/test_a.py": text}, set()) == []


def test_a_type_shipped_code_names_passes_in_a_test() -> None:
    real = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/uncertain-effect"
    files = {"packages/x/src/x/a.py": f'T = "{real}"\n', "packages/x/tests/test_a.py": f'T = "{real}."\n'}
    assert problems(files, set()) == []


def test_a_listed_type_passes_and_a_stale_or_redundant_listing_line_is_refused() -> None:
    negative = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/other"
    real = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/uncertain-effect"
    assert problems({"tests/test_a.py": negative}, {negative}) == []
    stale = problems({}, {negative})
    assert len(stale) == 1 and "no test names it" in stale[0]
    redundant = problems({"src/a.py": real, "tests/test_a.py": real}, {real})
    assert len(redundant) == 1 and "names it already" in redundant[0]


def test_the_listing_itself_is_not_read_as_a_test_file() -> None:
    negative = "https://probityai.github.io/agent-evidence-vectors/predicate/v1/other"
    found = problems({LISTING: negative + "\n"}, {negative})
    assert found == [f"{negative} is in {LISTING} but no test names it; delete the line"]


def test_what_counts_as_a_test_file() -> None:
    for rel in ("tests/a.py", "packages/x/tests/data/a.json", "node/x/test/a.ts", "x/__tests__/a.js",
                "packages/probity-ratchet-cases/tests_agentdojo/a.py", "src/test_a.py", "a/b_test.go",
                "node/x/src/a.test.ts", "crates/x/testdata/a.json"):
        assert is_test_path(rel), rel
    for rel in ("packages/x/src/x/a.py", "docs/tests.md", "spec/a.json", "src/contest/a.py"):
        assert not is_test_path(rel), rel
