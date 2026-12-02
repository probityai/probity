import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent))


def pytest_configure(config: Any) -> None:
    """``regression_guard(reason)``: a test whose subject predates the change that adds it, so it may pass on the base
    source; ``scripts/red_on_main.py`` prints the reason and refuses every other added test green on the base."""
    config.addinivalue_line("markers", "regression_guard(reason): a test whose subject predates the change")
