"""Differential test of the Agentic-Datacenter bundle reader against labels that hold by construction.

The generator (adc_bundle_gen.py) writes a bundle from random step mixes, applies one randomly drawn mutation, and
returns the verdict that mutation calls for. No oracle runs: the owner's verifier is not read and not run here.
"""

from __future__ import annotations

import random
from pathlib import Path

from adc_bundle_gen import CONSISTENT, MUTATIONS, make_bundle, mutated

from agent_evidence_verify.adapters.adc_bundle import check

DRAWS = 400


def test_generated_bundles_match_labels_by_construction(tmp_path: Path) -> None:
    rng = random.Random(20261211)
    names = sorted(MUTATIONS)
    seen: dict[str, int] = {}
    wrong: list[str] = []
    for draw in range(DRAWS):
        seed = rng.randrange(10**6)
        src = tmp_path / f"s{draw}"
        make_bundle(src, seed, steps=rng.randint(4, 9))
        assert check(src)["verdict"] == CONSISTENT, f"as-made seed {seed}"
        name = names[draw % len(names)] if draw < len(names) * 5 else rng.choice(names)
        dst = tmp_path / f"m{draw}"
        label = mutated(src, dst, name)
        answer = check(dst)
        seen[name] = seen.get(name, 0) + 1
        if answer["verdict"] != label:
            wrong.append(f"{name} seed {seed}: want {label}, got {answer['verdict']} ({answer['detail'][:120]})")
        assert answer["verdict"] != CONSISTENT or label == CONSISTENT, f"{name} seed {seed}: a changed bundle read as clean"
    assert not wrong, "\n".join(wrong[:10])
    assert set(seen) == set(names), "every mutation class was drawn"
