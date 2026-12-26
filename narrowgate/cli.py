"""Command-line interface — Phase 0 stub.

Planned commands (blueprint §6.2): ``narrowgate admit|scan|verify|explain``.
Phase 0 exposes only ``--version``; the sub-commands are Phase 1.
"""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from . import __version__

PLANNED_COMMANDS = ("admit", "scan", "verify", "explain")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="narrowgate",
        description="Narrowing-only configuration trust contract for AI coding agents (Phase 0 scaffold).",
    )
    parser.add_argument("--version", action="version", version=f"narrowgate {__version__}")
    parser.add_argument(
        "command",
        nargs="?",
        help=f"planned sub-command {', '.join(PLANNED_COMMANDS)} (Phase 1)",
    )
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    print(
        f"narrowgate: sub-command {args.command!r} is not implemented in the Phase 0 scaffold "
        f"(Phase 1: {', '.join(PLANNED_COMMANDS)}).",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
