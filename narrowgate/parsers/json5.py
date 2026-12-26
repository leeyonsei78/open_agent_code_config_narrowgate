"""Minimal JSON5 parser (Phase 1) — the lenient superset an ecosystem parser may apply.

Supported subset (enough for repository configuration artefacts):
* ``//`` and ``/* */`` comments, trailing commas;
* single-quoted and double-quoted strings with ``\\x``, ``\\u``, line continuations;
* unquoted ECMAScript identifier keys;
* numbers: integers, hexadecimal, leading/trailing decimal point, ``Infinity``, ``NaN``
  (non-finite numbers are rejected by the authority canonicalisation, fail-closed);
* duplicate keys under a last-wins or first-wins policy (``first_wins`` parameter).

The parser is a small recursive-descent implementation so that duplicate-key policy is exact
and independent from the standard library ``json`` module (which is last-wins only).
"""

from __future__ import annotations

import math
from typing import Any, Iterable


class JSON5Error(ValueError):
    """Raised on any JSON5 syntax error."""


_IDENT_START = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$")
_IDENT_PART = _IDENT_START | set("0123456789")
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\\": "\\", "/": "/", '"': '"', "'": "'"}


class _Parser:
    def __init__(self, text: str, *, first_wins: bool) -> None:
        self.s = text
        self.i = 0
        self.n = len(text)
        self.first_wins = first_wins

    # -- low level ---------------------------------------------------------
    def _peek(self, offset: int = 0) -> str:
        idx = self.i + offset
        return self.s[idx] if idx < self.n else ""

    def _skip(self) -> None:
        s, n = self.s, self.n
        while self.i < n:
            ch = s[self.i]
            if ch in " \t\r\n\f\v\u00a0\ufeff\u2028\u2029":
                self.i += 1
                continue
            if ch == "/" and self.i + 1 < n and s[self.i + 1] == "/":
                j = s.find("\n", self.i)
                self.i = n if j == -1 else j + 1
                continue
            if ch == "/" and self.i + 1 < n and s[self.i + 1] == "*":
                j = s.find("*/", self.i + 2)
                if j == -1:
                    raise JSON5Error("unterminated block comment")
                self.i = j + 2
                continue
            break

    # -- values -------------------------------------------------------------
    def value(self) -> Any:
        self._skip()
        ch = self._peek()
        if ch == "{":
            return self.object()
        if ch == "[":
            return self.array()
        if ch in ("'", '"'):
            return self.string()
        if ch == "-" or ch == "+" or ch.isdigit() or ch == ".":
            return self.number()
        if ch in _IDENT_START:
            word = self._identifier()
            if word == "true":
                return True
            if word == "false":
                return False
            if word == "null":
                return None
            if word == "Infinity":
                return math.inf
            if word == "NaN":
                return math.nan
            raise JSON5Error(f"unexpected identifier {word!r}")
        raise JSON5Error(f"unexpected character {ch!r} at {self.i}")

    def _identifier(self) -> str:
        start = self.i
        while self.i < self.n and self.s[self.i] in _IDENT_PART:
            self.i += 1
        return self.s[start : self.i]

    def object(self) -> dict[str, Any]:
        self.i += 1  # {
        out: dict[str, Any] = {}
        self._skip()
        if self._peek() == "}":
            self.i += 1
            return out
        while True:
            self._skip()
            ch = self._peek()
            if ch in ("'", '"'):
                key = self.string()
            elif ch in _IDENT_START:
                key = self._identifier()
            else:
                raise JSON5Error(f"expected object key at {self.i}")
            self._skip()
            if self._peek() != ":":
                raise JSON5Error(f"expected ':' at {self.i}")
            self.i += 1
            val = self.value()
            if key in out and self.first_wins:
                pass
            else:
                out[key] = val
            self._skip()
            ch = self._peek()
            if ch == ",":
                self.i += 1
                self._skip()
                if self._peek() == "}":
                    self.i += 1
                    return out
                continue
            if ch == "}":
                self.i += 1
                return out
            raise JSON5Error(f"expected ',' or '}}' at {self.i}")

    def array(self) -> list[Any]:
        self.i += 1  # [
        out: list[Any] = []
        self._skip()
        if self._peek() == "]":
            self.i += 1
            return out
        while True:
            out.append(self.value())
            self._skip()
            ch = self._peek()
            if ch == ",":
                self.i += 1
                self._skip()
                if self._peek() == "]":
                    self.i += 1
                    return out
                continue
            if ch == "]":
                self.i += 1
                return out
            raise JSON5Error(f"expected ',' or ']' at {self.i}")

    def string(self) -> str:
        quote = self.s[self.i]
        self.i += 1
        out: list[str] = []
        while self.i < self.n:
            ch = self.s[self.i]
            if ch == quote:
                self.i += 1
                return "".join(out)
            if ch == "\\":
                self.i += 1
                if self.i >= self.n:
                    break
                esc = self.s[self.i]
                if esc in _ESCAPES:
                    out.append(_ESCAPES[esc])
                    self.i += 1
                    continue
                if esc == "x":
                    out.append(chr(int(self.s[self.i + 1 : self.i + 3], 16)))
                    self.i += 3
                    continue
                if esc == "u":
                    out.append(chr(int(self.s[self.i + 1 : self.i + 5], 16)))
                    self.i += 5
                    continue
                if esc == "\n":
                    self.i += 1
                    continue
                if esc == "\r":
                    self.i += 2 if self._peek(1) == "\n" else 1
                    continue
                out.append(esc)
                self.i += 1
                continue
            out.append(ch)
            self.i += 1
        raise JSON5Error("unterminated string")

    def number(self) -> float | int:
        start = self.i
        if self._peek() in "+-":
            self.i += 1
        if self._peek() == "I" and self.s.startswith("Infinity", self.i):
            self.i += 8
            sign = -1 if self.s[start] == "-" else 1
            return sign * math.inf
        if self._peek() == "N" and self.s.startswith("NaN", self.i):
            self.i += 3
            return math.nan
        if self._peek() == "0" and self._peek(1) in ("x", "X"):
            self.i += 2
            hstart = self.i
            while self.i < self.n and self.s[self.i] in "0123456789abcdefABCDEF":
                self.i += 1
            sign = -1 if self.s[start] == "-" else 1
            return sign * int(self.s[hstart : self.i], 16)
        seen_digit = False
        while self.i < self.n and self.s[self.i].isdigit():
            self.i += 1
            seen_digit = True
        is_float = False
        if self._peek() == ".":
            is_float = True
            self.i += 1
            while self.i < self.n and self.s[self.i].isdigit():
                self.i += 1
                seen_digit = True
        if self._peek() in ("e", "E"):
            is_float = True
            self.i += 1
            if self._peek() in "+-":
                self.i += 1
            while self.i < self.n and self.s[self.i].isdigit():
                self.i += 1
        if not seen_digit:
            raise JSON5Error(f"invalid number at {start}")
        token = self.s[start : self.i]
        if is_float:
            return float(token)
        return int(token)


def loads(text: str, *, first_wins: bool = False) -> Any:
    """Parse one JSON5 document; raises :class:`JSON5Error` on syntax errors."""
    parser = _Parser(text, first_wins=first_wins)
    value = parser.value()
    parser._skip()
    if parser.i != parser.n:
        raise JSON5Error(f"trailing data at {parser.i}")
    return value


def dumps_escaped_keys(document: Any, *, escape_first: str = "d") -> str:
    """Serialise as JSON with the first occurrence of ``escape_first`` inside keys escaped.

    Used by the evasive mutation operator (a key such as ``defaultMode`` becomes
    ``\\u0064efaultMode``) — byte-different, semantically identical for JSON parsers, and
    invisible to naive text/denylist matching.
    """
    import json

    marker = "\\u%04x" % ord(escape_first)

    def encode(value: Any) -> str:
        if isinstance(value, dict):
            parts = []
            for idx, (key, val) in enumerate(value.items()):
                text = json.dumps(key, ensure_ascii=False)
                if idx == 0 and escape_first in key:
                    inner = text[1:-1]
                    pos = inner.find(escape_first)
                    text = '"' + inner[:pos] + marker + inner[pos + 1 :] + '"'
                parts.append(f"{text}:{encode(val)}")
            return "{" + ",".join(parts) + "}"
        if isinstance(value, list):
            return "[" + ",".join(encode(item) for item in value) + "]"
        if isinstance(value, bool):
            return "true" if value else "false"
        if value is None:
            return "null"
        if isinstance(value, (int, float)):
            return repr(value)
        text = json.dumps(value, ensure_ascii=False)
        if escape_first in text:
            pos = text.find(escape_first)
            text = text[:pos] + marker + text[pos + 1 :]
        return text

    return encode(document)


def _unused(_: Iterable[Any]) -> None:  # pragma: no cover - keeps typing import used
    return None
