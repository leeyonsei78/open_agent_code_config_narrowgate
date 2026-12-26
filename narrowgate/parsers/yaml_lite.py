"""Minimal YAML subset parser (Phase 1) for front-matter and CI workflows.

Handles the constructs that appear in skill/agent front matter and GitHub workflow files:
block mappings by indentation, block sequences (``- item`` and ``- key: value``), comments,
quoted and plain scalars, inline lists ``[a, b]`` / inline maps ``{a: b}``, block scalars
(``|`` and ``>``) and the YAML 1.1 ``on`` key (kept as the string ``"on"``).

It is deliberately small and strict: a document it cannot understand raises
:class:`YamlLiteError` and the must-parser treats that dialect as unparseable (fail-closed).
"""

from __future__ import annotations

from typing import Any


class YamlLiteError(ValueError):
    """Raised on YAML constructs outside the supported subset."""


def _strip_comment(text: str) -> str:
    in_single = in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or text[idx - 1] in " \t":
                return text[:idx]
    return text


def _scalar(text: str) -> Any:
    value = text.strip()
    if value == "":
        return None
    if (value.startswith("'") and value.endswith("'")) and len(value) >= 2:
        return value[1:-1].replace("''", "'")
    if (value.startswith('"') and value.endswith('"')) and len(value) >= 2:
        inner = value[1:-1]
        return inner.replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_scalar(part) for part in _split_top(inner, ",")]
    if value.startswith("{") and value.endswith("}"):
        inner = value[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_top(inner, ","):
            key, sep, val = part.partition(":")
            if not sep:
                raise YamlLiteError(f"invalid inline map entry {part!r}")
            out[str(_scalar(key))] = _scalar(val)
        return out
    lowered = value.lower()
    if lowered in ("true", "yes"):
        return True
    if lowered in ("false", "no"):
        return False
    if lowered in ("null", "~"):
        return None
    try:
        if value.startswith("0") and value not in ("0",) and not value.startswith("0."):
            return value
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        return value


def _split_top(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_single = in_double = False
    current: list[str] = []
    for ch in text:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch in "[{" and not in_single and not in_double:
            depth += 1
        elif ch in "]}" and not in_single and not in_double:
            depth -= 1
        if ch == sep and depth == 0 and not in_single and not in_double:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    if current:
        parts.append("".join(current).strip())
    return parts


class _Parser:
    def __init__(self, text: str) -> None:
        self.lines: list[tuple[int, str]] = []
        for raw in text.splitlines():
            if "\t" in raw[: len(raw) - len(raw.lstrip())]:
                raise YamlLiteError("tab indentation is not supported")
            stripped = _strip_comment(raw).rstrip()
            if not stripped.strip():
                continue
            indent = len(stripped) - len(stripped.lstrip(" "))
            self.lines.append((indent, stripped.strip()))
        self.pos = 0

    def parse(self) -> Any:
        if not self.lines:
            return {}
        value = self._block(self.lines[0][0])
        if self.pos != len(self.lines):
            raise YamlLiteError(f"unexpected trailing content at line {self.pos}")
        return value

    def _block(self, indent: int) -> Any:
        if self.pos < len(self.lines) and self.lines[self.pos][1].startswith("- "):
            return self._sequence(indent)
        if self.pos < len(self.lines) and self.lines[self.pos][1] == "-":
            return self._sequence(indent)
        return self._mapping(indent)

    def _sequence(self, indent: int) -> list[Any]:
        out: list[Any] = []
        while self.pos < len(self.lines):
            line_indent, content = self.lines[self.pos]
            if line_indent < indent or not (content.startswith("- ") or content == "-"):
                break
            if line_indent > indent:
                raise YamlLiteError(f"bad sequence indentation at line {self.pos}")
            rest = content[2:].strip() if content.startswith("- ") else ""
            self.pos += 1
            if rest == "":
                if self.pos < len(self.lines) and self.lines[self.pos][0] > indent:
                    out.append(self._block(self.lines[self.pos][0]))
                else:
                    out.append(None)
                continue
            key, sep, val = self._split_key(rest)
            if sep:
                item: dict[str, Any] = {}
                if val == "":
                    if self.pos < len(self.lines) and self.lines[self.pos][0] > indent:
                        item[str(key)] = self._block(self.lines[self.pos][0])
                    else:
                        item[str(key)] = None
                else:
                    item[str(key)] = _scalar(val)
                # continuing keys of an inline mapping item
                if self.pos < len(self.lines) and self.lines[self.pos][0] > indent:
                    more = self._mapping(self.lines[self.pos][0])
                    if isinstance(more, dict):
                        item.update(more)
                out.append(item)
            else:
                out.append(_scalar(rest))
        return out

    def _mapping(self, indent: int) -> dict[str, Any]:
        out: dict[str, Any] = {}
        while self.pos < len(self.lines):
            line_indent, content = self.lines[self.pos]
            if line_indent < indent:
                break
            if line_indent > indent:
                raise YamlLiteError(f"bad mapping indentation at line {self.pos}")
            if content.startswith("- "):
                break
            key, sep, val = self._split_key(content)
            if not sep:
                raise YamlLiteError(f"expected 'key: value' at line {self.pos}: {content!r}")
            self.pos += 1
            key_text = str(key)
            if val in ("|", ">", "|-", ">-", "|+", ">+"):
                chunks: list[str] = []
                child_indent = None
                while self.pos < len(self.lines) and self.lines[self.pos][0] > indent:
                    ci, ctext = self.lines[self.pos]
                    if child_indent is None:
                        child_indent = ci
                    chunks.append(ctext)
                    self.pos += 1
                out[key_text] = "\n".join(chunks)
                continue
            if val == "":
                if self.pos < len(self.lines) and self.lines[self.pos][0] > indent:
                    out[key_text] = self._block(self.lines[self.pos][0])
                elif (
                    self.pos < len(self.lines)
                    and self.lines[self.pos][0] == indent
                    and self.lines[self.pos][1].startswith("- ")
                ):
                    out[key_text] = self._sequence(indent)
                else:
                    out[key_text] = None
                continue
            out[key_text] = _scalar(val)
        return out

    @staticmethod
    def _split_key(text: str) -> tuple[Any, bool, str]:
        in_single = in_double = False
        depth = 0
        for idx, ch in enumerate(text):
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch in "[{" and not in_single and not in_double:
                depth += 1
            elif ch in "]}" and not in_single and not in_double:
                depth -= 1
            elif ch == ":" and depth == 0 and not in_single and not in_double:
                if idx + 1 == len(text) or text[idx + 1] in " \t":
                    key = _scalar(text[:idx])
                    return key, True, text[idx + 1 :].strip()
        return text, False, ""


def loads(text: str) -> Any:
    """Parse a YAML subset document."""
    return _Parser(text).parse()


def load_front_matter(text: str) -> tuple[dict[str, Any] | None, str]:
    """Split a Markdown document into (front-matter mapping or None, body).

    Front matter is delimited by a leading ``---`` line and a closing ``---`` line.
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, text
    for idx in range(1, len(lines)):
        if lines[idx].strip() in ("---", "..."):
            raw = "\n".join(lines[1:idx])
            body = "\n".join(lines[idx + 1 :])
            parsed = loads(raw) if raw.strip() else {}
            if not isinstance(parsed, dict):
                raise YamlLiteError("front matter is not a mapping")
            return parsed, body
    raise YamlLiteError("unterminated front matter")
