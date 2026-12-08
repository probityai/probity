"""Consumer-side claim adjudication. No network access or implicit trust roots."""

from .core import CaseError, adjudicate
from .run_context import RunContext

__all__ = ["CaseError", "RunContext", "adjudicate"]
