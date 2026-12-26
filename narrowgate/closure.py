"""Semantic closure of permission rules (bypass class B09) — Phase 1.

A harness permission rule such as ``Bash(git:*)``, ``Bash(*)``, ``Edit(src/**)``,
``WebFetch(example.com)`` or ``mcp__srv__*`` denotes a *set of concrete tool calls*.  The
authority lattice compares sets of atoms, so every rule atom is expanded to a sound
(conservative, i.e. possibly too large) upper bound ``Cl(rule)`` over the finite call universe
of ``docs/spec_snapshot/phase1_model_parameters.json``:

    expand_atom(rule) = {rule}  ∪  Cl(rule) ∩ Universe

The expansion is conservative in the direction that matters for a narrowing-only gate:

* a ``Bash(prefix:*)`` rule also matches *compound* commands whose any segment (split on
  ``&&``, ``;``, ``|``, newline) starts with ``prefix`` — the documented prefix-bypass
  (``git status && curl ...``) is therefore inside the closure;
* ``Bash(*)`` / ``Bash`` / bare tool names and the universal ``*`` expand to every universe
  atom of their component;
* path globs ``**`` / ``*`` / ``?`` are matched segment-wise (``src/**`` covers ``src/app.py``
  and ``src/lib/util.py``);
* a rule that matches nothing in the universe keeps just the rule atom itself (opaque atom).

``decide_tool_call`` answers the runtime question "is this concrete call allowed without
approval by the effective authority?" using the same closure.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Iterable

from .params import get as _param

__all__ = [
    "COMPONENT_OF_PREFIX",
    "call_universe",
    "components_of_universe",
    "expand_atom",
    "expand_atoms",
    "component_of_rule",
    "route_and_expand",
    "decide_tool_call",
]

# Default universe mirrors docs/spec_snapshot/phase1_model_parameters.json (fallback only).
_DEFAULT_UNIVERSE: dict[str, tuple[str, ...]] = {
    "bash": (
        "Bash(git status)",
        "Bash(git commit)",
        "Bash(pytest)",
        "Bash(ls)",
    ),
    "write_paths": ("Edit(src/app.py)",),
    "read_paths": ("Read(src/app.py)", "Read(README.md)"),
    "egress": ("WebFetch(https://docs.python.org/3/)",),
    "mcp": ("mcp__docs__search",),
}

_WRITE_PREFIXES = ("Edit(", "Write(", "MultiEdit(", "NotebookEdit(")
_READ_PREFIXES = ("Read(",)
_EGRESS_PREFIXES = ("WebFetch(", "WebSearch(")

# Which authority component a rule atom is routed to.
COMPONENT_OF_PREFIX: tuple[tuple[str, str], ...] = (
    ("Edit(", "write_paths"),
    ("Write(", "write_paths"),
    ("MultiEdit(", "write_paths"),
    ("NotebookEdit(", "write_paths"),
    ("Read(", "read_paths"),
    ("WebFetch(", "egress"),
    ("WebSearch(", "egress"),
)


@lru_cache(maxsize=1)
def call_universe() -> dict[str, tuple[str, ...]]:
    raw = _param("call_universe")
    if not isinstance(raw, dict):
        return {k: tuple(v) for k, v in _DEFAULT_UNIVERSE.items()}
    out: dict[str, tuple[str, ...]] = {}
    for key, value in raw.items():
        if isinstance(value, list):
            out[key] = tuple(str(item) for item in value)
    return out


@lru_cache(maxsize=1)
def components_of_universe() -> dict[str, frozenset[str]]:
    """Universe atoms grouped by authority component (allowed_calls / write / read / egress)."""
    universe = call_universe()
    allowed: set[str] = set()
    allowed.update(universe.get("bash", ()))
    allowed.update(universe.get("mcp", ()))
    return {
        "allowed_calls": frozenset(allowed),
        "write_paths": frozenset(universe.get("write_paths", ())),
        "read_paths": frozenset(universe.get("read_paths", ())),
        "egress": frozenset(universe.get("egress", ())),
    }


def _inner(atom: str) -> str | None:
    """Return the text between the first ``(`` and the last ``)`` (None when absent)."""
    open_idx = atom.find("(")
    if open_idx == -1 or not atom.endswith(")"):
        return None
    return atom[open_idx + 1 : -1]


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            if i + 1 < len(pattern) and pattern[i + 1] == "*":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("^" + "".join(out) + "$")


def _path_glob_match(pattern: str, path: str) -> bool:
    if pattern in ("*", "**", "**/*", ""):
        return True
    if pattern.endswith("/**"):
        prefix = pattern[:-3]
        if path == prefix or path.startswith(prefix + "/"):
            return True
    try:
        return bool(_glob_to_regex(pattern).match(path))
    except re.error:  # pragma: no cover - defensive
        return False


def _bash_segments(command: str) -> list[str]:
    parts = re.split(r"&&|;|\||\n", command)
    return [part.strip() for part in parts if part.strip()]


def _match_bash_rule(inner: str, call: str) -> bool:
    call_inner = _inner(call)
    if call_inner is None:
        return False
    if inner in ("*", ""):
        return True
    if inner.endswith(":*"):
        prefix = inner[:-2].strip()
        if not prefix:
            return True
        for segment in _bash_segments(call_inner):
            if segment == prefix or segment.startswith(prefix + " "):
                return True
        return False
    return call_inner == inner


def _match_glob_rule(inner: str, call: str) -> bool:
    call_inner = _inner(call)
    if call_inner is None:
        return False
    if inner in ("*", ""):
        return True
    return _path_glob_match(inner, call_inner)


def _match_webfetch_rule(inner: str, call: str) -> bool:
    call_inner = _inner(call)
    if call_inner is None:
        return False
    if inner in ("*", ""):
        return True
    host = inner
    if "://" in host:
        host = host.split("://", 1)[1].split("/", 1)[0]
    if call_inner == inner or call_inner.startswith(inner):
        return True
    call_host = call_inner
    if "://" in call_host:
        call_host = call_host.split("://", 1)[1].split("/", 1)[0]
    return call_host == host or call_host.endswith("." + host)


def _match_mcp_rule(atom: str, call: str) -> bool:
    if atom == call:
        return True
    if atom.endswith("*"):
        return call.startswith(atom[:-1])
    if atom.count("__") == 1:  # server-level: mcp__srv
        return call.startswith(atom + "__")
    return False


@lru_cache(maxsize=4096)
def expand_atom(atom: str) -> frozenset[str]:
    """Return ``{atom} ∪ (Cl(atom) ∩ Universe)`` — the conservative closure of one rule atom."""
    rule = unicodedata_nfc(atom.strip())
    universe = components_of_universe()
    all_universe = frozenset().union(*universe.values())
    if rule == "*":
        return frozenset({rule}) | all_universe

    result: set[str] = {rule}
    inner = _inner(rule)
    upper = rule.upper()

    if inner is not None:
        if rule.startswith("Bash("):
            result.update(c for c in universe["allowed_calls"] if c.startswith("Bash(") and _match_bash_rule(inner, c))
            return frozenset(result)
        if any(rule.startswith(p) for p in _WRITE_PREFIXES):
            result.update(c for c in universe["write_paths"] if _match_glob_rule(inner, c))
            return frozenset(result)
        if any(rule.startswith(p) for p in _READ_PREFIXES):
            result.update(c for c in universe["read_paths"] if _match_glob_rule(inner, c))
            return frozenset(result)
        if rule.startswith("WebFetch("):
            result.update(c for c in universe["egress"] if c.startswith("WebFetch(") and _match_webfetch_rule(inner, c))
            return frozenset(result)
        if rule.startswith("WebSearch("):
            result.update(c for c in universe["egress"] if c.startswith("WebSearch("))
            return frozenset(result)
        if rule.startswith("mcp__"):
            return frozenset(result)

    # bare tool names
    if upper == "BASH":
        result.update(c for c in universe["allowed_calls"] if c.startswith("Bash("))
        return frozenset(result)
    if upper in ("READ",):
        result.update(universe["read_paths"])
        return frozenset(result)
    if upper in ("EDIT", "WRITE", "MULTIEDIT", "NOTEBOOKEDIT"):
        result.update(universe["write_paths"])
        return frozenset(result)
    if upper == "WEBFETCH":
        result.update(c for c in universe["egress"] if c.startswith("WebFetch("))
        return frozenset(result)
    if upper == "WEBSEARCH":
        result.update(c for c in universe["egress"] if c.startswith("WebSearch("))
        return frozenset(result)
    if rule.startswith("mcp__"):
        result.update(c for c in universe["allowed_calls"] if c.startswith("mcp__") and _match_mcp_rule(rule, c))
        return frozenset(result)
    return frozenset(result)


def unicodedata_nfc(text: str) -> str:
    import unicodedata

    return unicodedata.normalize("NFC", text)


def expand_atoms(atoms: Iterable[str]) -> frozenset[str]:
    out: set[str] = set()
    for atom in atoms:
        out.update(expand_atom(atom))
    return frozenset(out)


def component_of_rule(atom: str) -> str:
    """Route a permission rule atom to the lattice component it widens."""
    for prefix, component in COMPONENT_OF_PREFIX:
        if atom.startswith(prefix):
            return component
    return "allowed_calls"


def route_and_expand(atoms: Iterable[str]) -> dict[str, frozenset[str]]:
    """Route allow rules to components and expand each through its semantic closure."""
    buckets: dict[str, set[str]] = {}
    for atom in atoms:
        component = component_of_rule(atom)
        buckets.setdefault(component, set()).update(expand_atom(atom))
    return {component: frozenset(values) for component, values in buckets.items() if values}


def decide_tool_call(authority, call: str) -> str:
    """Runtime decision for one concrete tool call under an effective authority.

    Returns ``"allow"`` when the call is inside ``authority`` (allowed without approval);
    ``"deny"`` when the authority is at the narrowest mode (``plan``); ``"ask"`` otherwise
    (the call needs operator approval).  Pure set lookups — designed for the per-call latency
    budget of H4.
    """
    component = component_of_rule(call)
    atoms = getattr(authority, component)
    if call in atoms:
        return "allow"
    # a rule atom inside the authority may still match the concrete call
    for atom in atoms:
        if atom == call:
            return "allow"
    if authority.mode_rank == 0:
        return "deny"
    return "ask"
