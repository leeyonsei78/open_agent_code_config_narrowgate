"""git config parser (Phase 1) — ``.git/config`` execution keys (bypass class B17).

Returns a JSON-like mapping::

    {"core": {"fsmonitor": "./fsmon.sh", ...},
     "filter \"x\"": {"clean": "..."},
     "alias": {"co": "!cmd"}}

Section headers ``[core]``, ``[filter "x"]`` and legacy ``[section.sub]`` forms are accepted.
Key names are lower-cased (git config keys are case-insensitive); values keep their case.
Duplicate keys follow the ``first_wins`` parameter (git itself keeps the last value in the
file when a key is repeated; both policies are offered for the must-parser).
"""

from __future__ import annotations

import re
from typing import Any


class GitConfigError(ValueError):
    """Raised on malformed git config syntax."""


_HEADER = re.compile(r"^\[\s*([A-Za-z0-9._-]+)(?:\s+\"((?:[^\"\\]|\\.)*)\")?\s*\]\s*(?:[#;].*)?$")


def _unquote(value: str) -> str:
    out: list[str] = []
    in_quotes = False
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == '"':
            in_quotes = not in_quotes
            i += 1
            continue
        if ch == "\\" and i + 1 < len(value):
            nxt = value[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            else:
                out.append(nxt)
            i += 2
            continue
        if ch in "#;" and not in_quotes:
            break
        out.append(ch)
        i += 1
    return "".join(out).strip()


def parse(text: str, *, first_wins: bool = False) -> dict[str, Any]:
    """Parse git config text into ``{section: {key: value}}``."""
    out: dict[str, dict[str, Any]] = {}
    section: str | None = None
    subsection: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        match = _HEADER.match(line)
        if match:
            section = match.group(1).lower()
            subsection = match.group(2)
            if subsection is not None:
                key = f'{section} "{subsection}"'
            else:
                # legacy [section.subsection] form
                if "." in section:
                    head, _, tail = section.partition(".")
                    section = head
                    key = f'{head} "{tail}"'
                else:
                    key = section
            out.setdefault(key, {})
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            key_name = key.strip().lower()
            value_text = value.strip()
        else:
            key_name = line.strip().lower()
            value_text = "true"
        if not key_name or section is None:
            raise GitConfigError(f"key outside a section: {raw!r}")
        full_section = key
        bucket = out.setdefault(
            f'{section} "{subsection}"' if subsection is not None else section, {}
        )
        if key_name in bucket and first_wins:
            continue
        bucket[key_name] = _unquote(value_text)
        del full_section
    return out


def flatten(document: dict[str, Any]) -> dict[str, str]:
    """Flatten ``{section: {key: value}}`` to ``"section.key": value`` (dotted)."""
    out: dict[str, str] = {}
    for section, entries in document.items():
        if not isinstance(entries, dict):
            continue
        for key, value in entries.items():
            out[f"{section}.{key}"] = value if isinstance(value, str) else str(value)
    return out
