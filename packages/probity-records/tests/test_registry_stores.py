"""Check the registry's binding counts across ASTs, scope depths and source snapshots."""

from __future__ import annotations

import ast
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import pytest
from hypothesis import given
from hypothesis import strategies as st
from test_mutate_ai_passport_harness import _load


@pytest.fixture(scope="module")
def registry() -> ModuleType:
    """Import the same harness as the registry tests without running any mutations."""
    return _load(real=True)


# A source fragment, the attribute writes it contributes and its module-only declarations.
FRAGMENTS = (
    ("box.tag = 1", 1, 0),
    ("box.tag += 1", 1, 0),
    ("del box.tag", 1, 0),
    ("setattr(box, 'tag', 1)", 1, 0),
    ("delattr(box, 'tag')", 1, 0),
    ("object.__setattr__(box, 'tag', 1)", 1, 0),
    ("object.__delattr__(box, 'tag')", 1, 0),
    ("global tag, tag", 0, 1),
    ("global tag\nglobal tag", 0, 2),
    ("def write():\n    global tag\n    box.tag = 42", 1, 1),
    ("box.tag", 0, 0),
    ("box.other = 'tag'", 0, 0),
    ("getattr(box, 'tag')", 0, 0),
    ("setattr(box, name, 1)", 0, 0),
    ("setattr(box, 1, 'tag')", 0, 0),
    ("setattr(box)", 0, 0),
    ("tag = 1", 0, 0),
)


class TestRegistryStores:
    class TestPassingCases:
        @given(rows=st.lists(st.sampled_from(FRAGMENTS), max_size=25))
        def test_counts_at_each_depth(
            self, registry: ModuleType, rows: list[tuple[str, int, int]]
        ) -> None:
            """A nested member sees attribute writes, a top-level name also sees globals."""
            stores = registry._Stores()
            for source, _, _ in rows:
                stores.add(ast.parse(source))
            writes = sum(amount for _, amount, _ in rows)
            declarations = sum(amount for _, _, amount in rows)
            assert stores.count("tag", module_level=False) == writes
            assert stores.count("tag", module_level=True) == writes + declarations

        def test_repeated_lookups_do_not_rescan_modules(
            self, registry: ModuleType, tmp_path: Path
        ) -> None:
            """Count full module walks instead of relying on runner speed."""
            (tmp_path / "owner.py").write_text("tag = 1\nother = 2\n")
            (tmp_path / "peer.py").write_text("box.extra = 3\n")
            scan = registry._Scan(tmp_path)
            with patch.object(ast, "walk", wraps=ast.walk) as walk:
                peer = scan.tree("peer.py")
                owner = scan.tree("owner.py")
                for name in ("tag", "other", "tag"):
                    digest, error = scan.premise("owner.py", name)
                    assert digest is not None and error is None
            modules = [
                call.args[0]
                for call in walk.call_args_list
                if isinstance(call.args[0], ast.Module)
            ]
            assert modules.count(peer) == modules.count(owner) == 1

        @pytest.mark.regression_guard(
            "The original walk counted global declarations only for module-level names."
        )
        def test_globals_do_not_rebind_methods(
            self, registry: ModuleType, tmp_path: Path
        ) -> None:
            """A global declaration does not compete with a method of the same spelling."""
            (tmp_path / "owner.py").write_text("class Box:\n    def tag(self): pass\n")
            (tmp_path / "other.py").write_text("global tag\n")
            scan = registry._Scan(tmp_path)
            scan.tree("other.py")
            digest, error = scan.premise("owner.py", "Box.tag")
            assert error is None and digest is not None

    class TestFailingCases:
        @pytest.mark.regression_guard(
            "The original walk included later modules once and kept each scan independent."
        )
        @pytest.mark.parametrize(
            "source", ["box.tag = 2", "del box.tag", "global tag, tag"]
        )
        def test_late_module_invalidates_earlier_answer(
            self, registry: ModuleType, tmp_path: Path, source: str
        ) -> None:
            """Read every module once and keep counts local to each scan."""
            (tmp_path / "owner.py").write_text("tag = 1\n")
            other = tmp_path / "other.py"
            other.write_text(source)
            scan = registry._Scan(tmp_path)
            first = scan.premise("owner.py", "tag")
            assert first[0] is not None and first[1] is None
            assert scan.tree("other.py") is scan.tree("other.py")
            assert scan.premise("owner.py", "tag") == (
                None,
                "tag: tag is bound 2 times, not once by one unconditional statement",
            )
            other.write_text("box.other = 2\n")
            fresh = registry._Scan(tmp_path)
            fresh.tree("other.py")
            assert fresh.premise("owner.py", "tag") == first
