"""A grant's url_safe constraint has one verdict in both readers, whatever Python runs it.

``constraints._private_host`` asks the running interpreter's ``ipaddress`` table (``is_global``), and the twin's
``privateHost`` reads a table written into ``verify.ts`` from one CPython release. The tables differ between CPython
releases and from the twin's, so one URL gets two verdicts: ``192.0.0.0/24`` outside ``192.0.0.0/29`` is private on
CPython 3.12 and global in the twin; ``5f00::/16`` is private in the twin and global on every CPython release tested
(3.12.2, 3.12.13, 3.12.14, 3.13.3, 3.13.15); on CPython 3.12.0 to 3.12.3 ``3fff::/20``, ``2002::/16``,
``64:ff9b:1::/48``, ``2001:20::/28`` and ``2001:4:112::/48`` move as well. Each host below is asked of both readers
under every url_safe constraint; the controls agree on every release.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from probity_records import constraints

TWIN = Path(__file__).resolve().parents[3] / "node" / "probity-records-verify" / "src" / "verify.ts"
CONSTRAINTS: tuple[dict[str, Any], ...] = (
    {"type": "url_safe"},
    {"type": "url_safe", "schemes": ["http", "https"]},
)
#: Hosts the readers judged differently on the interpreter of the PR's proof and CI (CPython 3.12) or on every release.
SPLIT = ["192.0.0.8", "192.0.0.23", "192.0.0.177", "192.0.0.255", "[::ffff:192.0.0.22]", "[::ffff:192.0.0.200]",
         "[5f00::]", "[5f00::1]", "[5f00:ffff::1]"]
#: Hosts whose class moved between CPython 3.12 patch releases (the package allows Python 3.12.0 and later).
BY_RELEASE = ["[3fff::1]", "[2002::1]", "[2002:a00:1::]", "[64:ff9b:1::1]", "[2001:20::1]", "[2001:4:112::1]"]
#: Controls: the same answer on every release and in the twin.
CONTROLS = ["8.8.8.8", "10.0.0.1", "192.0.0.9", "192.0.0.1", "100.64.0.1", "[::1]", "[::ffff:8.8.8.8]", "[2001:db8::1]"]
HOSTS = SPLIT + BY_RELEASE + CONTROLS

_JUDGE = """
import(process.argv[1]).then((m) => {
  const { values, constraints } = JSON.parse(require("node:fs").readFileSync(process.argv[2], "utf8"));
  const run = (f) => { try { return f(); } catch (e) { return "RAISED:" + e.constructor.name; } };
  require("node:fs").writeFileSync(process.argv[3], JSON.stringify(values.map((v) => constraints.map((c) => run(() => m.check(c, v))))));
});
"""


@pytest.fixture(scope="module")
def twin(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[Any]]:
    values = [f"https://{h}/" for h in HOSTS]
    work = tmp_path_factory.mktemp("url-safe-split")
    (work / "in.json").write_text(json.dumps({"values": values, "constraints": CONSTRAINTS}))
    done = subprocess.run(["node", "-e", _JUDGE, str(TWIN), str(work / "in.json"), str(work / "out.json")],
                          capture_output=True, text=True, check=False)  # fmt: skip
    assert done.returncode == 0, f"the TypeScript twin did not run: {done.stderr[-800:]}"
    return dict(zip(HOSTS, json.loads((work / "out.json").read_text()), strict=True))


@pytest.mark.parametrize("host", HOSTS)
def test_both_readers_judge_url_safe_alike_on_every_interpreter(host: str, twin: dict[str, list[Any]]) -> None:
    url = f"https://{host}/"
    assert constraints.url_parts(url) is not None, url
    python = [constraints.check(c, url) for c in CONSTRAINTS]
    assert python == twin[host], f"{url}: Python {python}, twin {twin[host]}"
