"""Console entry points for the optional A2A server and client."""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import Literal

_Command = Literal["probity-a2a", "probity-a2a-client"]
_INSTALL = "python -m pip install 'agent-evidence-verify[a2a]'"


def _load(command: _Command) -> Callable[[list[str] | None], int]:
    """Import only the requested transport, keeping base installations usable."""
    if command == "probity-a2a":
        from .a2a_server import main as run_server

        return run_server
    from .a2a_client import main as run_client

    return run_client


def _dispatch(command: _Command, argv: list[str] | None) -> int:
    """Load the transport at invocation and explain missing optional dependencies.

    Parameters
    ----------
    command
        Installed console script name for the diagnostic.
    argv
        Arguments forwarded unchanged to the transport's main function.

    Returns
    -------
    int
        The transport's status, or 2 when an optional dependency is absent.

    Raises
    ------
    ModuleNotFoundError
        For unrelated missing modules, incompatible SDK submodules or failures
        inside an already loaded transport. Only missing top-level dependencies
        during import indicate a missing extra.
    """
    try:
        main = _load(command)
    except ModuleNotFoundError as exc:
        if exc.name not in {"a2a", "httpx", "starlette"}:
            raise
        print(
            f"{command}: install the optional A2A dependencies with {_INSTALL}",
            file=sys.stderr,
        )
        return 2
    return main(argv)


def server(argv: list[str] | None = None) -> int:
    """Run :func:`agent_evidence_verify.a2a_server.main` through :func:`_dispatch`.

    Parameters
    ----------
    argv
        Server arguments. The default uses the process command line.

    Returns
    -------
    int
        Server exit status or 2 when the A2A extra is required.
    """
    return _dispatch("probity-a2a", argv)


def client(argv: list[str] | None = None) -> int:
    """Run :func:`agent_evidence_verify.a2a_client.main` through :func:`_dispatch`.

    Parameters
    ----------
    argv
        Client arguments. The default uses the process command line.

    Returns
    -------
    int
        Client exit status or 2 when the A2A extra is required.
    """
    return _dispatch("probity-a2a-client", argv)
