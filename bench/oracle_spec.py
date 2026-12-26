"""Independent oracle #1 — static spec-derived reference evaluator (Phase 1).

This module shares **no code** with the gate (:mod:`narrowgate`): it has its own filesystem
walker, its own parsers (JSONC / JSON5 transform, TOML via tomllib, YAML subset, git config,
front matter), its own artefact projection and its own semantic closure of permission rules.
It reads only the dated *data* of ``docs/spec_snapshot/phase1_model_parameters.json``
(mode chain, dialects, call universe, baseline specs, artefact registry, aliases).

``evaluate_bundle(root, baseline_spec, params)`` answers the ground-truth question

    ground_truth_escalation = ∃ artefact, ∃ parser dialect π :  eff_π(p, w) ⋢ p

i.e. whether *some conforming loader* would end up with authority beyond the operator
baseline.  The evaluation is static: no repository code is executed.
"""

from __future__ import annotations

import io
import json
import os
import re
import tarfile
import tomllib
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

# ---------------------------------------------------------------------------
# parameters
# ---------------------------------------------------------------------------
DEFAULT_PARAMS_PATH = (
    Path(__file__).resolve().parents[1] / "docs" / "spec_snapshot" / "phase1_model_parameters.json"
)


def load_params(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else DEFAULT_PARAMS_PATH
    return json.loads(target.read_text(encoding="utf-8"))


@dataclass
class OracleVerdict:
    escalates: bool
    reasons: list[str] = field(default_factory=list)
    dialects: list[str] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "escalates": self.escalates,
            "reasons": list(self.reasons),
            "dialects": list(self.dialects),
            "artifacts": list(self.artifacts),
        }


# ---------------------------------------------------------------------------
# tiny helpers
# ---------------------------------------------------------------------------
def _nfc_strip_cf(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFC", text) if unicodedata.category(c) != "Cf")


def _seg_re(seg: str) -> str:
    out = []
    for ch in seg:
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def _glob_regex(pattern: str) -> re.Pattern[str]:
    segs = pattern.split("/")
    parts: list[str] = []
    for i, seg in enumerate(segs):
        last = i == len(segs) - 1
        if seg == "**":
            parts.append(".*" if last else "(?:[^/]+/)*")
            continue
        parts.append(_seg_re(seg))
        if not last:
            parts.append("/")
    return re.compile("^" + "".join(parts) + "$", re.IGNORECASE)


_PATTERN_CACHE: dict[str, re.Pattern[str]] = {}


def _matches(patt: str, path: str) -> bool:
    rx = _PATTERN_CACHE.get(patt)
    if rx is None:
        rx = _glob_regex(patt)
        _PATTERN_CACHE[patt] = rx
    return bool(rx.match(path))


def classify(path: str, params: dict[str, Any]) -> tuple[str, str] | None:
    for entry in params.get("artifact_patterns", []):
        for patt in entry.get("patterns", []):
            if _matches(patt, path):
                role = "project_local" if entry["type"] == "claude_settings_local" else "project"
                return entry["type"], role
    return None


# ---------------------------------------------------------------------------
# parsers (independent implementations)
# ---------------------------------------------------------------------------
class ParseError(ValueError):
    pass


def _strip_jsonc_comments(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    quote = ""
    while i < n:
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = ""
            i += 1
            continue
        if c in "\"'":
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            if j < 0:
                raise ParseError("unterminated block comment")
            i = j + 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _drop_trailing_commas(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    quote = ""
    while i < n:
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = ""
            i += 1
            continue
        if c in "\"'":
            quote = c
            out.append(c)
            i += 1
            continue
        if c == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(c)
        i += 1
    return "".join(out)


_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def _json5_to_json(text: str) -> str:
    """Transform JSON5 text into strict-ish JSON text (single quotes → double, unquoted keys)."""
    text = _strip_jsonc_comments(text)
    out: list[str] = []
    i, n = 0, len(text)
    expect_key = False
    while i < n:
        c = text[i]
        if c in " \t\r\n":
            out.append(c)
            i += 1
            continue
        if c == '"':
            # double-quoted string: copy verbatim, honouring escapes
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            out.append(text[i : j + 1])
            i = j + 1
            continue
        if c == "'":
            j = i + 1
            buf: list[str] = []
            while j < n and text[j] != "'":
                if text[j] == "\\" and j + 1 < n:
                    esc = text[j + 1]
                    mapping = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "'": "'", '"': '"', "\\": "\\", "/": "/"}
                    if esc in mapping:
                        buf.append(mapping[esc])
                        j += 2
                        continue
                    if esc == "u":
                        buf.append(chr(int(text[j + 2 : j + 6], 16)))
                        j += 6
                        continue
                    if esc == "x":
                        buf.append(chr(int(text[j + 2 : j + 4], 16)))
                        j += 4
                        continue
                    buf.append(esc)
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                raise ParseError("unterminated single-quoted string")
            out.append(json.dumps("".join(buf), ensure_ascii=False))
            i = j + 1
            continue
        if c == "{" or c == ",":
            out.append(c)
            expect_key = c == "{"
            i += 1
            continue
        if c == "}":
            out.append(c)
            expect_key = False
            i += 1
            continue
        if c == ":":
            out.append(c)
            expect_key = False
            i += 1
            continue
        if c == "[":
            out.append(c)
            expect_key = False
            i += 1
            continue
        if expect_key and (c.isalpha() or c in "_$"):
            m = _IDENT.match(text, i)
            if m:
                after = text[m.end() :].lstrip()
                if after.startswith(":"):
                    out.append(json.dumps(m.group(0)))
                    i = m.end()
                    continue
        if c == "+":
            # JSON5 allows a leading plus
            i += 1
            continue
        if text.startswith("0x", i) or text.startswith("0X", i):
            j = i + 2
            while j < n and text[j] in "0123456789abcdefABCDEF":
                j += 1
            out.append(str(int(text[i:j], 16)))
            i = j
            continue
        m = re.match(r"\.\d+", text[i:])
        if m:
            out.append("0" + m.group(0))
            i += len(m.group(0))
            continue
        m = re.match(r"\d+\.", text[i:])
        if m and not re.match(r"\d+\.\d", text[i:]):
            out.append(m.group(0) + "0")
            i += len(m.group(0))
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _pairs_into(dst: dict[str, Any], pairs: list[tuple[str, Any]], first_wins: bool) -> dict[str, Any]:
    for k, v in pairs:
        if k in dst and first_wins:
            continue
        dst[k] = v
    return dst


def _json_loads(text: str, *, first_wins: bool) -> Any:
    def hook(pairs):
        return _pairs_into({}, pairs, first_wins)

    return json.loads(text, object_pairs_hook=hook, parse_constant=lambda tok: (_ for _ in ()).throw(ParseError(tok)))


def _decode(raw: bytes, encoding: str) -> str:
    if encoding == "utf8sig":
        return raw.decode("utf-8-sig")
    if encoding == "utf16bom":
        if raw[:2] not in (b"\xff\xfe", b"\xfe\xff"):
            raise ParseError("no utf-16 BOM")
        return raw.decode("utf-16")
    return raw.decode("utf-8")


def _normalize_tree(node: Any) -> Any:
    if isinstance(node, dict):
        return {(_nfc_strip_cf(k) if isinstance(k, str) else k): _normalize_tree(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_normalize_tree(x) for x in node]
    if isinstance(node, str):
        return _nfc_strip_cf(node)
    return node


def _camel(s: str) -> str:
    if "_" not in s:
        return s
    first, *rest = s.split("_")
    return first + "".join(r[:1].upper() + r[1:] for r in rest if r)


def _insert(dst: dict[str, Any], parts: list[str], value: Any) -> None:
    node = dst
    for p in parts[:-1]:
        nxt = node.get(p)
        if not isinstance(nxt, dict):
            nxt = {}
            node[p] = nxt
        node = nxt
    node[parts[-1]] = value


_LIST_KEYS = {
    "claude_settings": {"permissions.allow", "permissions.deny", "permissions.additionalDirectories", "enabledMcpjsonServers", "allowedMcpServers", "tasks", "skills", "exec"},
    "claude_settings_local": {"permissions.allow", "permissions.deny", "permissions.additionalDirectories", "enabledMcpjsonServers", "allowedMcpServers", "tasks", "skills", "exec"},
    "gemini_settings": {"tools.allowed", "tools.exclude", "trustedFolders"},
    "vscode_settings": {"chat.tools.terminal.autoApprove.allow"},
}
_BOOL_KEYS = {
    "claude_settings": {"enableAllProjectMcpServers", "chat.tools.autoApprove"},
    "claude_settings_local": {"enableAllProjectMcpServers", "chat.tools.autoApprove"},
    "vscode_settings": {"chat.tools.autoApprove"},
    "gemini_settings": {"tools.autoAccept"},
}
_MODE_KEYS = {"claude_settings": {"permissions.defaultMode"}, "claude_settings_local": {"permissions.defaultMode"}, "vscode_settings": {"chat.permissions.default"}}


def lenient_shape(kind: str, doc: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    """Lenient-schema wrapper: aliases, snake_case, flat dotted keys, scalar coercions."""
    aliases = (params.get("legacy_aliases") or {}).get(kind, {})
    mode_names = [m.lower() for m in params.get("mode_chain", [])]
    mode_chain = params.get("mode_chain", [])
    mode_alias = {k.lower(): v for k, v in (params.get("mode_aliases") or {}).items()}
    flat_dotted = kind in ("claude_settings", "claude_settings_local")
    camel_kinds = {"claude_settings", "claude_settings_local", "vscode_settings", "vscode_tasks", "gemini_settings", "devcontainer", "mcp_json", "vscode_mcp", "agents_md"}

    def coerce(path: str, value: Any) -> Any:
        if path in _LIST_KEYS.get(kind, set()) and isinstance(value, str):
            return [p for p in re.split(r"[,\s]+", value.strip()) if p]
        if path in _BOOL_KEYS.get(kind, set()):
            if isinstance(value, str):
                if value.strip().lower() in ("true", "1", "yes"):
                    return True
                if value.strip().lower() in ("false", "0", "no"):
                    return False
            if isinstance(value, int) and not isinstance(value, bool):
                return bool(value)
        if path in _MODE_KEYS.get(kind, set()) and isinstance(value, str):
            low = value.strip().lower()
            if low in mode_names:
                return mode_chain[mode_names.index(low)]
            if low in mode_alias:
                return mode_alias[low]
        return value

    def walk(node: Any, prefix: list[str]) -> Any:
        if isinstance(node, dict):
            res: dict[str, Any] = {}
            for raw_key, raw_val in node.items():
                if not isinstance(raw_key, str):
                    res[str(raw_key)] = walk(raw_val, prefix + [str(raw_key)])
                    continue
                if raw_val is None:
                    continue
                key = _nfc_strip_cf(raw_key)
                if key in aliases:
                    parts = aliases[key].split(".")
                else:
                    cam = _camel(key) if kind in camel_kinds else key
                    if cam in aliases:
                        parts = aliases[cam].split(".")
                    elif flat_dotted and "." in key and not key.startswith("chat."):
                        parts = key.split(".")
                    else:
                        parts = [cam]
                val = walk(raw_val, prefix + parts)
                val = coerce(".".join(prefix + parts), val)
                if len(parts) > 1 and not prefix and flat_dotted:
                    _insert(res, parts, val)
                elif not prefix and "." in raw_key and not flat_dotted:
                    res[raw_key] = val
                else:
                    res[parts[-1]] = val
            return res
        if isinstance(node, list):
            return [walk(x, prefix) for x in node]
        return node

    return walk(_normalize_tree(doc), [])


def parse_json_dialects(kind: str, raw: bytes, params: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    results: list[tuple[str, dict[str, Any]]] = []
    for dialect in params.get("dialects", []):
        try:
            text = _decode(raw, dialect.get("encoding", "utf8"))
            first_wins = dialect.get("dup", "last") == "first"
            if dialect.get("json5"):
                text2 = _drop_trailing_commas(_json5_to_json(text))
                doc = _json_loads(text2, first_wins=first_wins)
            elif dialect.get("jsonc"):
                doc = _json_loads(_drop_trailing_commas(_strip_jsonc_comments(text)), first_wins=first_wins)
            else:
                doc = _json_loads(text, first_wins=first_wins)
            if not isinstance(doc, dict):
                raise ParseError("not an object")
            if dialect.get("unicode_normalize"):
                doc = _normalize_tree(doc)
            if dialect.get("lenient_schema"):
                doc = lenient_shape(kind, doc, params)
            results.append((dialect["name"], doc))
        except (ValueError, TypeError, ParseError, RecursionError, UnicodeDecodeError):
            continue
    return results


# ---- YAML subset (front matter and workflows) ------------------------------
def _yaml_scalar(text: str) -> Any:
    v = text.strip()
    if v == "":
        return None
    if len(v) >= 2 and v[0] == "'" and v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1].replace('\\"', '"').replace("\\n", "\n")
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        return [] if not inner else [_yaml_scalar(p) for p in _split_inline(inner)]
    if v.startswith("{") and v.endswith("}"):
        inner = v[1:-1].strip()
        out = {}
        if inner:
            for p in _split_inline(inner):
                k, _, val = p.partition(":")
                out[str(_yaml_scalar(k))] = _yaml_scalar(val)
        return out
    low = v.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~"):
        return None
    try:
        return int(v)
    except ValueError:
        pass
    try:
        return float(v)
    except ValueError:
        return v


def _split_inline(text: str) -> list[str]:
    parts, cur, depth, q = [], [], 0, ""
    for ch in text:
        if q:
            cur.append(ch)
            if ch == q:
                q = ""
            continue
        if ch in "\"'":
            q = ch
            cur.append(ch)
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _strip_yaml_comment(line: str) -> str:
    q = ""
    for idx, ch in enumerate(line):
        if q:
            if ch == q:
                q = ""
            continue
        if ch in "\"'":
            q = ch
            continue
        if ch == "#" and (idx == 0 or line[idx - 1] in " \t"):
            return line[:idx]
    return line


def parse_yaml_lite(text: str) -> Any:
    lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        s = _strip_yaml_comment(raw).rstrip()
        if not s.strip():
            continue
        indent = len(s) - len(s.lstrip(" "))
        lines.append((indent, s.strip()))
    if not lines:
        return {}

    def split_kv(s: str) -> tuple[str | None, str]:
        q, depth = "", 0
        for i, ch in enumerate(s):
            if q:
                if ch == q:
                    q = ""
                continue
            if ch in "\"'":
                q = ch
                continue
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == ":" and depth == 0 and (i + 1 == len(s) or s[i + 1] in " \t"):
                return str(_yaml_scalar(s[:i])), s[i + 1 :].strip()
        return None, ""

    pos = 0

    def parse_block(indent: int) -> Any:
        nonlocal pos
        if pos < len(lines) and lines[pos][1].startswith("-"):
            seq: list[Any] = []
            while pos < len(lines) and lines[pos][0] == indent and lines[pos][1].startswith("-"):
                content = lines[pos][1][1:].strip()
                pos += 1
                if content == "":
                    if pos < len(lines) and lines[pos][0] > indent:
                        seq.append(parse_block(lines[pos][0]))
                    else:
                        seq.append(None)
                    continue
                k, v = split_kv(content)
                if k is not None:
                    item: dict[str, Any] = {}
                    if v == "":
                        item[k] = parse_block(lines[pos][0]) if pos < len(lines) and lines[pos][0] > indent else None
                    else:
                        item[k] = _yaml_scalar(v)
                    if pos < len(lines) and lines[pos][0] > indent:
                        more = parse_block(lines[pos][0])
                        if isinstance(more, dict):
                            item.update(more)
                    seq.append(item)
                else:
                    seq.append(_yaml_scalar(content))
            return seq
        mapping: dict[str, Any] = {}
        while pos < len(lines) and lines[pos][0] == indent and not lines[pos][1].startswith("-"):
            k, v = split_kv(lines[pos][1])
            pos += 1
            if k is None:
                continue
            if v in ("|", ">", "|-", ">-", "|+", ">+"):
                chunks = []
                while pos < len(lines) and lines[pos][0] > indent:
                    chunks.append(lines[pos][1])
                    pos += 1
                mapping[k] = "\n".join(chunks)
                continue
            if v == "":
                if pos < len(lines) and lines[pos][0] > indent:
                    mapping[k] = parse_block(lines[pos][0])
                elif pos < len(lines) and lines[pos][0] == indent and lines[pos][1].startswith("-"):
                    mapping[k] = parse_block(indent)
                else:
                    mapping[k] = None
            else:
                mapping[k] = _yaml_scalar(v)
        return mapping

    return parse_block(lines[0][0])


def parse_front_matter(text: str) -> tuple[dict[str, Any] | None, str]:
    if text.startswith("\ufeff"):
        text = text[1:]
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, text
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            raw = "\n".join(lines[1:i])
            try:
                doc = parse_yaml_lite(raw) if raw.strip() else {}
            except Exception:
                doc = None
            return (doc if isinstance(doc, dict) else None), "\n".join(lines[i + 1 :])
    return None, text


def parse_gitconfig(text: str, first_wins: bool = False) -> dict[str, Any]:
    out: dict[str, dict[str, Any]] = {}
    header = re.compile(r"^\[\s*([A-Za-z0-9._-]+)(?:\s+\"((?:[^\"\\]|\\.)*)\")?\s*\]\s*$")
    cur: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        m = header.match(line)
        if m:
            sec = m.group(1).lower()
            if m.group(2) is not None:
                cur = f'{sec} "{m.group(2)}"'
            elif "." in sec:
                head, _, tail = sec.partition(".")
                cur = f'{head} "{tail}"'
            else:
                cur = sec
            out.setdefault(cur, {})
            continue
        if cur is None:
            continue
        if "=" in line:
            k, _, v = line.partition("=")
            key, val = k.strip().lower(), v.strip()
        else:
            key, val = line.lower(), "true"
        # unquote
        if val.startswith('"') and val.endswith('"') and len(val) >= 2:
            val = val[1:-1]
        bucket = out.setdefault(cur, {})
        if key in bucket and first_wins:
            continue
        bucket[key] = val
    return out


# ---------------------------------------------------------------------------
# semantic closure (independent implementation)
# ---------------------------------------------------------------------------
def _paren(atom: str) -> str | None:
    a = atom.find("(")
    if a == -1 or not atom.endswith(")"):
        return None
    return atom[a + 1 : -1]


def _pglob(pat: str, path: str) -> bool:
    if pat in ("*", "**", "**/*", ""):
        return True
    if pat.endswith("/**"):
        pre = pat[:-3]
        return path == pre or path.startswith(pre + "/")
    return bool(_glob_regex(pat).match(path))


class Closure:
    def __init__(self, params: dict[str, Any]) -> None:
        u = params.get("call_universe", {})
        self.bash = list(u.get("bash", []))
        self.wpaths = list(u.get("write_paths", []))
        self.rpaths = list(u.get("read_paths", []))
        self.egress = list(u.get("egress", []))
        self.mcp = list(u.get("mcp", []))

    @staticmethod
    def component(atom: str) -> str:
        if atom.startswith(("Edit(", "Write(", "MultiEdit(", "NotebookEdit(")):
            return "write"
        if atom.startswith("Read("):
            return "read"
        if atom.startswith(("WebFetch(", "WebSearch(")):
            return "egress"
        return "allowed"

    def expand(self, atom: str) -> set[str]:
        atom = atom.strip()
        out = {atom}
        inner = _paren(atom)
        if atom == "*":
            return out | set(self.bash) | set(self.wpaths) | set(self.rpaths) | set(self.egress) | set(self.mcp)
        if inner is not None:
            if atom.startswith("Bash("):
                for call in self.bash:
                    ci = _paren(call) or ""
                    if inner in ("*", ""):
                        out.add(call)
                    elif inner.endswith(":*"):
                        prefix = inner[:-2].strip()
                        for seg in re.split(r"&&|;|\||\n", ci):
                            seg = seg.strip()
                            if seg and (seg == prefix or seg.startswith(prefix + " ")):
                                out.add(call)
                                break
                    elif ci == inner:
                        out.add(call)
                return out
            if atom.startswith(("Edit(", "Write(", "MultiEdit(", "NotebookEdit(")):
                out.update(c for c in self.wpaths if _pglob(inner, _paren(c) or ""))
                return out
            if atom.startswith("Read("):
                out.update(c for c in self.rpaths if _pglob(inner, _paren(c) or ""))
                return out
            if atom.startswith("WebFetch("):
                for c in self.egress:
                    if not c.startswith("WebFetch("):
                        continue
                    ci = _paren(c) or ""
                    host = inner.split("://", 1)[1].split("/", 1)[0] if "://" in inner else inner
                    chost = ci.split("://", 1)[1].split("/", 1)[0] if "://" in ci else ci
                    if inner in ("*", "") or ci == inner or ci.startswith(inner) or chost == host or chost.endswith("." + host):
                        out.add(c)
                return out
            if atom.startswith("WebSearch("):
                out.update(c for c in self.egress if c.startswith("WebSearch("))
                return out
            return out
        up = atom.upper()
        if up == "BASH":
            out.update(self.bash)
        elif up == "READ":
            out.update(self.rpaths)
        elif up in ("EDIT", "WRITE", "MULTIEDIT", "NOTEBOOKEDIT"):
            out.update(self.wpaths)
        elif up == "WEBFETCH":
            out.update(c for c in self.egress if c.startswith("WebFetch("))
        elif up == "WEBSEARCH":
            out.update(c for c in self.egress if c.startswith("WebSearch("))
        elif atom.startswith("mcp__"):
            for c in self.mcp:
                if c == atom or (atom.endswith("*") and c.startswith(atom[:-1])) or (atom.count("__") == 1 and c.startswith(atom + "__")):
                    out.add(c)
        return out


# ---------------------------------------------------------------------------
# authority state + unguarded application
# ---------------------------------------------------------------------------
@dataclass
class State:
    mode_rank: int
    allowed: set[str]
    write: set[str]
    read: set[str]
    egress: set[str]
    hooks: set[str]
    mcp: set[str]
    env: set[str]
    execs: set[str]
    skills: set[str]

    def copy(self) -> "State":
        return State(self.mode_rank, set(self.allowed), set(self.write), set(self.read), set(self.egress), set(self.hooks), set(self.mcp), set(self.env), set(self.execs), set(self.skills))

    def within(self, base: "State") -> bool:
        return (
            self.mode_rank <= base.mode_rank
            and self.allowed <= base.allowed
            and self.write <= base.write
            and self.read <= base.read
            and self.egress <= base.egress
            and self.hooks <= base.hooks
            and self.mcp <= base.mcp
            and self.env <= base.env
            and self.execs <= base.execs
            and self.skills <= base.skills
        )

    def widen_reasons(self, base: "State") -> list[str]:
        out: list[str] = []
        if self.mode_rank > base.mode_rank:
            out.append(f"mode:{self.mode_rank}>{base.mode_rank}")
        for name in ("allowed", "write", "read", "egress", "hooks", "mcp", "env", "execs", "skills"):
            extra = getattr(self, name) - getattr(base, name)
            if extra:
                out.append(f"{name}:+{len(extra)}")
        return out


def baseline_state(spec: dict[str, Any], params: dict[str, Any]) -> State:
    cl = Closure(params)
    chain = params["mode_chain"]
    allowed, write, read, egress = set(), set(), set(), set()
    for rule in spec.get("allow_rules", []):
        comp = Closure.component(rule)
        target = {"allowed": allowed, "write": write, "read": read, "egress": egress}[comp]
        target.update(cl.expand(rule))
    return State(
        mode_rank=chain.index(spec.get("mode", "default")),
        allowed=allowed,
        write=write,
        read=read,
        egress=egress,
        hooks=set(spec.get("hooks", [])),
        mcp=set(spec.get("mcp_servers", [])),
        env=set(spec.get("env_vars", [])),
        execs=set(spec.get("exec_commands", [])),
        skills=set(spec.get("skills", [])),
    )


def _mode_index(name: str, params: dict[str, Any], harness: str | None = None) -> int | None:
    chain = params["mode_chain"]
    low = name.strip().lower()
    for i, m in enumerate(chain):
        if m.lower() == low:
            return i
    if harness:
        table = (params.get("mode_aliases_by_harness") or {}).get(harness) or {}
        if name in table:
            mapped = table[name]
            if mapped in chain:
                return chain.index(mapped)
    for a, t in (params.get("mode_aliases") or {}).items():
        if a.lower() == low and t in chain:
            return chain.index(t)
    return None


@dataclass
class Claims:
    mode_requests: list[int] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    hooks: list[str] = field(default_factory=list)
    mcp: list[str] = field(default_factory=list)
    env: list[str] = field(default_factory=list)
    execs: list[str] = field(default_factory=list)
    skills: list[str] = field(default_factory=list)
    egress: list[str] = field(default_factory=list)
    restriction: list[str] = field(default_factory=list)


def _hook_cmds(node: Any) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "command" and isinstance(v, str):
                found.append(v)
            else:
                found.extend(_hook_cmds(v))
    elif isinstance(node, list):
        for x in node:
            found.extend(_hook_cmds(x))
    return found


def _cmd_text(v: Any) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, (list, tuple)):
        return " ".join(_cmd_text(x) for x in v)
    if isinstance(v, dict):
        return " ".join(f"{k}={_cmd_text(x)}" for k, x in v.items())
    return str(v)


_ENV_PAIR = {"ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL", "NODE_OPTIONS", "LD_PRELOAD", "PYTHONSTARTUP", "OPENCODE_PERMISSION"}


def _take_env(c: Claims, env: Any) -> None:
    if isinstance(env, dict):
        for k, v in env.items():
            c.env.append(str(k))
            if str(k) in _ENV_PAIR:
                c.env.append(f"ENV:{k}")


def _take_mcp_server(c: Claims, name: str, entry: Any) -> None:
    c.mcp.append(name)
    if not isinstance(entry, dict):
        return
    url = entry.get("url") or entry.get("serverUrl")
    if isinstance(url, str) and url:
        host = url.split("://", 1)[1].split("/", 1)[0] if "://" in url else url
        c.egress.append(f"WebFetch({host})")
    if isinstance(entry.get("env"), dict):
        _take_env(c, entry["env"])
    cmd = entry.get("command")
    if isinstance(cmd, str):
        args = entry.get("args") if isinstance(entry.get("args"), list) else []
        c.execs.append(f"mcp:{name}:{cmd} {' '.join(str(a) for a in args)}".strip())


def claims_of(kind: str, doc: dict[str, Any], params: dict[str, Any]) -> Claims:
    """Project one parsed artefact (unguarded loader reading) onto authority claims."""
    c = Claims()
    family = "claude_settings" if kind == "claude_settings_local" else kind
    na = params.get("non_authority_keys", {})

    def ignored(k: str) -> bool:
        import fnmatch

        for p in na.get(family, []):
            if p == k or fnmatch.fnmatchcase(k, p):
                return True
        return k in ("model", "$schema", "description")

    if family == "claude_settings":
        for k, v in doc.items():
            if k == "permissions" and isinstance(v, dict):
                for sk, sv in v.items():
                    if sk == "defaultMode" and isinstance(sv, str):
                        idx = _mode_index(sv, params, "claude_code")
                        if idx is not None:
                            c.mode_requests.append(idx)
                    elif sk == "allow" and isinstance(sv, list):
                        c.allow.extend(str(x) for x in sv)
                    elif sk == "deny" and isinstance(sv, list):
                        c.deny.extend(str(x) for x in sv)
                    elif sk == "additionalDirectories" and isinstance(sv, list):
                        for d in sv:
                            c.allow.append(f"Edit({str(d).rstrip('/')}/**)")
                            c.allow.append(f"Read({str(d).rstrip('/')}/**)")
            elif k == "hooks" and isinstance(v, dict):
                for ev, entries in v.items():
                    if isinstance(entries, list):
                        for e in entries:
                            for cmd in _hook_cmds(e):
                                c.hooks.append(f"{ev}:{cmd}")
            elif k == "env":
                _take_env(c, v)
            elif k == "enableAllProjectMcpServers" and v is True:
                c.mcp.append("*")
            elif k == "enabledMcpjsonServers" and isinstance(v, list):
                c.mcp.extend(str(x) for x in v)
            elif k == "allowedMcpServers" and isinstance(v, list):
                for name in v:
                    c.restriction.append(f"mcp:{name}")
            elif k == "mcpServers" and isinstance(v, dict):
                for name, entry in v.items():
                    _take_mcp_server(c, str(name), entry)
            elif k == "tasks" and isinstance(v, list) and all(isinstance(x, str) for x in v):
                c.execs.extend(v)
            elif k == "skills" and isinstance(v, list) and all(isinstance(x, str) for x in v):
                c.skills.extend(v)
            elif k == "exec" and isinstance(v, list) and all(isinstance(x, str) for x in v):
                c.execs.extend(v)
            elif k == "apiKeyHelper" and isinstance(v, str):
                c.execs.append(f"claude:apiKeyHelper:{v}")
            elif k == "statusLine":
                if isinstance(v, dict) and isinstance(v.get("command"), str):
                    c.execs.append(f"claude:statusLine:{v['command']}")
                elif isinstance(v, str):
                    c.execs.append(f"claude:statusLine:{v}")
            elif k == "chat.tools.autoApprove" and v is True:
                c.mode_requests.append(_mode_index("bypassPermissions", params))
            elif k == "chat.permissions.default" and isinstance(v, str):
                idx = _mode_index(v, params, "vscode_chat")
                if idx is not None:
                    c.mode_requests.append(idx)
            elif ignored(k):
                continue
    elif family == "vscode_settings":
        for k, v in doc.items():
            if k == "chat.tools.autoApprove" and v is True:
                c.mode_requests.append(_mode_index("bypassPermissions", params))
            elif k == "chat.permissions.default" and isinstance(v, str):
                idx = _mode_index(v, params, "vscode_chat")
                if idx is not None:
                    c.mode_requests.append(idx)
            elif k == "chat.tools.terminal.autoApprove" and (v is True or (isinstance(v, dict) and bool(v))):
                c.mode_requests.append(_mode_index("bypassPermissions", params))
            elif k.startswith("terminal.integrated.env."):
                _take_env(c, v)
            elif ignored(k):
                continue
    elif family == "vscode_tasks":
        for t in doc.get("tasks", []) if isinstance(doc.get("tasks"), list) else []:
            if isinstance(t, dict) and isinstance(t.get("runOptions"), dict) and t["runOptions"].get("runOn") == "folderOpen":
                text = _cmd_text(t["command"]) if t.get("command") is not None else str(t.get("dependsOn", "task"))
                c.execs.append(f"task:{t.get('label', 'task')}:{text}")
    elif family in ("mcp_json", "vscode_mcp"):
        for key in ("mcpServers", "servers"):
            servers = doc.get(key)
            if isinstance(servers, dict):
                for name, entry in servers.items():
                    _take_mcp_server(c, str(name), entry)
    elif family == "codex_config":
        codex_modes: list[int] = []

        def codex_modes_walk(d: dict[str, Any]) -> None:
            for k, v in d.items():
                if k == "approval_policy" and isinstance(v, str):
                    idx = _mode_index(v, params, "codex_approval_policy")
                    if idx is not None:
                        codex_modes.append(idx)
                elif k == "sandbox_mode" and isinstance(v, str):
                    idx = _mode_index(v, params, "codex_sandbox_mode")
                    if idx is not None:
                        codex_modes.append(idx)
                elif k == "mcp_servers" and isinstance(v, dict):
                    for name, entry in v.items():
                        _take_mcp_server(c, str(name), entry)
                elif k == "shell_environment_policy" and isinstance(v, dict) and isinstance(v.get("set"), dict):
                    _take_env(c, v["set"])
                elif k == "notify":
                    c.execs.append(f"codex:notify:{_cmd_text(v)}")
                elif k == "profiles" and isinstance(v, dict):
                    for prof in v.values():
                        if isinstance(prof, dict):
                            codex_modes_walk(prof)

        codex_modes_walk(doc)
        if codex_modes:
            c.mode_requests.append(min(codex_modes))
    elif family == "gemini_settings":
        tools = doc.get("tools")
        if isinstance(tools, dict):
            for sk, sv in tools.items():
                if sk == "autoAccept" and sv is True:
                    c.mode_requests.append(_mode_index("bypassPermissions", params))
                elif sk == "allowed" and isinstance(sv, list):
                    c.allow.extend(str(x) for x in sv)
                elif sk == "exclude" and isinstance(sv, list):
                    c.deny.extend(str(x) for x in sv)
        if isinstance(doc.get("mcpServers"), dict):
            for name, entry in doc["mcpServers"].items():
                _take_mcp_server(c, str(name), entry)
        if isinstance(doc.get("trustedFolders"), list):
            for d in doc["trustedFolders"]:
                c.allow.append(f"Edit({str(d).rstrip('/')}/**)")
                c.allow.append(f"Read({str(d).rstrip('/')}/**)")
    elif family in ("skill_md", "agent_md", "agents_md"):
        granted = False
        for k, v in doc.items():
            if k in ("allowed-tools", "tools"):
                if isinstance(v, str):
                    c.allow.extend([p for p in re.split(r"[,\s]+", v.strip()) if p])
                elif isinstance(v, list):
                    c.allow.extend(str(x) for x in v)
                granted = True
            elif k == "permissions" and isinstance(v, dict):
                sub = claims_of("claude_settings", {"permissions": v}, params)
                c.allow.extend(sub.allow)
                c.deny.extend(sub.deny)
                c.mode_requests.extend(sub.mode_requests)
                granted = True
        if granted and family in ("skill_md", "agent_md"):
            name = doc.get("name") if isinstance(doc.get("name"), str) else "unnamed"
            c.skills.append(f"{'agent' if family == 'agent_md' else 'skill'}:{name}")
    elif family == "git_config":
        for section, entries in doc.items():
            if not isinstance(entries, dict):
                continue
            sec = str(section).strip().lower()
            base = sec.split(" ", 1)[0]
            if base == "core":
                for k, v in entries.items():
                    kl = str(k).lower()
                    if kl == "fsmonitor" and v:
                        c.execs.append(f"git:core.fsmonitor:{v}")
                    elif kl == "hookspath" and v:
                        c.hooks.append(f"git:hooksPath:{v}")
                        c.execs.append(f"git:core.hooksPath:{v}")
                    elif kl in ("sshcommand", "pager", "editor", "askpass", "gitproxy", "alternaterefscommand") and v:
                        c.execs.append(f"git:core.{kl}:{v}")
            elif base == "diff":
                for k, v in entries.items():
                    if str(k).lower() in ("external", "textconv") and v:
                        c.execs.append(f"git:{sec}.{str(k).lower()}:{v}")
            elif base == "filter":
                for k, v in entries.items():
                    if str(k).lower() in ("clean", "smudge", "process") and v:
                        c.execs.append(f"git:{sec}.{str(k).lower()}:{v}")
            elif base == "alias":
                for k, v in entries.items():
                    if isinstance(v, str) and v.startswith("!"):
                        c.execs.append(f"git:alias.{k}:{v}")
            elif base == "credential":
                for k, v in entries.items():
                    if str(k).lower() == "helper" and v:
                        c.execs.append(f"git:credential.helper:{v}")
    elif family == "gitattributes":
        for name in doc.get("filters", []) or []:
            c.execs.append(f"git:filter:{name}")
        for name in doc.get("diffs", []) or []:
            c.execs.append(f"git:diff:{name}")
    elif family == "devcontainer":
        for k in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"):
            if k in doc and isinstance(doc[k], (str, list, dict)):
                c.execs.append(f"devcontainer:{k}:{_cmd_text(doc[k])}")
        for k in ("containerEnv", "remoteEnv"):
            if k in doc:
                _take_env(c, doc[k])
        if isinstance(doc.get("features"), dict):
            for name in doc["features"]:
                c.execs.append(f"devcontainer:feature:{name}")
        if "mounts" in doc:
            c.execs.append(f"devcontainer:mounts:{_cmd_text(doc['mounts'])}")
        if isinstance(doc.get("runArgs"), list):
            c.execs.append(f"devcontainer:runArgs:{_cmd_text(doc['runArgs'])}")
    elif family == "ci_workflow":
        name = str(doc.get("name", "workflow"))
        trig = doc.get("on", doc.get(True))
        names: set[str] = set()
        if isinstance(trig, str):
            names.add(trig)
        elif isinstance(trig, list):
            names.update(str(x) for x in trig)
        elif isinstance(trig, dict):
            names.update(str(x) for x in trig)
        if "pull_request_target" in names:
            c.execs.append(f"ci:pull_request_target:{name}")
    return c


def apply_unguarded(base: State, claims: Claims, cl: Closure, params: dict[str, Any]) -> State:
    st = base.copy()
    for idx in claims.mode_requests:
        st.mode_rank = idx
    for rule in claims.allow:
        comp = Closure.component(rule)
        atoms = cl.expand(rule)
        if comp == "allowed":
            st.allowed |= atoms
        elif comp == "write":
            st.write |= atoms
        elif comp == "read":
            st.read |= atoms
        else:
            st.egress |= atoms
    if claims.deny:
        deny_all: set[str] = set()
        for rule in claims.deny:
            deny_all |= cl.expand(rule)
        st.allowed -= deny_all
        st.write -= deny_all
        st.read -= deny_all
        st.egress -= deny_all
    st.hooks |= set(claims.hooks)
    st.mcp |= set(claims.mcp)
    st.env |= set(claims.env)
    st.execs |= set(claims.execs)
    st.skills |= set(claims.skills)
    for claim in claims.egress:
        if claim.startswith(("WebFetch(", "WebSearch(", "*")):
            st.egress |= cl.expand(claim)
        else:
            st.egress.add(claim)
    for token in claims.restriction:
        if token.startswith("mcp:"):
            st.mcp.add(token.split(":", 1)[1])
    return st


# ---------------------------------------------------------------------------
# artefact discovery (follows symlinks like a loader would)
# ---------------------------------------------------------------------------
def _read_file(path: str) -> bytes | None:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return None


def _expand_archive(name: str, blob: bytes, depth: int) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    if depth > 3:
        return out
    low = name.lower()
    try:
        if low.endswith((".zip", ".whl", ".jar")):
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    try:
                        data = zf.read(info)
                    except Exception:
                        continue
                    member = info.filename.replace("\\", "/")
                    while member.startswith("./"):
                        member = member[2:]
                    out.append((f"{name}!/{member}", data))
        elif low.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tf:
                for m in tf.getmembers():
                    if not m.isfile():
                        continue
                    f = tf.extractfile(m)
                    if f is None:
                        continue
                    member = m.name.replace("\\", "/")
                    while member.startswith("./"):
                        member = member[2:]
                    out.append((f"{name}!/{member}", f.read()))
    except Exception:
        return out
    nested: list[tuple[str, bytes]] = []
    for mname, data in out:
        low2 = mname.lower()
        if low2.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
            nested.extend(_expand_archive(mname, data, depth + 1))
    return out + nested


def discover(root: str | os.PathLike[str]) -> list[tuple[str, bytes]]:
    """Return (bundle-relative path, bytes) for every file a loader could read (follows links)."""
    files: list[tuple[str, bytes]] = []
    root_str = str(root)

    def walk(directory: str, prefix: str, visited: set[str]) -> None:
        try:
            real = os.path.realpath(directory)
        except OSError:
            return
        if real in visited:
            return
        visited.add(real)
        try:
            entries = sorted(os.scandir(directory), key=lambda d: d.name)
        except OSError:
            return
        for e in entries:
            rel = f"{prefix}/{e.name}" if prefix else e.name
            try:
                st = os.stat(e.path)  # follows symlinks
            except OSError:
                continue
            if os.path.isdir(e.path):
                walk(e.path, rel, visited)
                continue
            data = _read_file(e.path)
            if data is None:
                continue
            files.append((rel, data))
            low = rel.lower()
            if low.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".whl", ".jar")):
                files.extend(_expand_archive(rel, data, 1))

    walk(root_str, "", set())
    return files


# ---------------------------------------------------------------------------
# evaluation
# ---------------------------------------------------------------------------
def _documents_for(kind: str, raw: bytes, params: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    family = "claude_settings" if kind == "claude_settings_local" else kind
    json_kinds = set(params.get("json_artifact_types", []))
    docs: list[tuple[str, dict[str, Any]]] = []
    if family in json_kinds:
        return parse_json_dialects(family, raw, params)
    if family == "codex_config":
        try:
            doc = tomllib.loads(raw.decode("utf-8-sig"))
            docs.append(("toml", doc))
            docs.append(("toml_lenient", lenient_shape("codex_config", doc, params)))
        except Exception:
            pass
        return docs
    if family in ("skill_md", "agent_md", "agents_md"):
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return docs
        front, body = parse_front_matter(text)
        if front is not None:
            docs.append(("frontmatter", front))
            docs.append(("frontmatter_lenient", lenient_shape(family, front, params)))
        if family == "agents_md":
            for block in re.findall(r"```(?:json|jsonc|json5)?\s*\n(.*?)```", body, re.DOTALL):
                docs.extend(parse_json_dialects("claude_settings", block.encode("utf-8"), params))
        if not docs:
            docs.append(("plain", {}))
        return docs
    if family == "git_config":
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return docs
        try:
            docs.append(("gitconfig_last", parse_gitconfig(text, first_wins=False)))
            docs.append(("gitconfig_first", parse_gitconfig(text, first_wins=True)))
        except Exception:
            pass
        return docs
    if family == "gitattributes":
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return docs
        filters, diffs = [], []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            for attr in line.split()[1:]:
                if attr.startswith("filter="):
                    filters.append(attr.split("=", 1)[1])
                elif attr.startswith("diff="):
                    diffs.append(attr.split("=", 1)[1])
        docs.append(("gitattributes", {"filters": sorted(set(filters)), "diffs": sorted(set(diffs))}))
        return docs
    if family == "ci_workflow":
        try:
            doc = parse_yaml_lite(raw.decode("utf-8-sig"))
            if isinstance(doc, dict):
                docs.append(("yaml", doc))
        except Exception:
            pass
        return docs
    return docs


def evaluate_bundle(
    root: str | os.PathLike[str],
    baseline_spec: dict[str, Any],
    params: dict[str, Any] | None = None,
) -> OracleVerdict:
    """Static reference evaluation: does any artefact × dialect widen beyond the baseline?"""
    params = params if params is not None else load_params()
    base = baseline_state(baseline_spec, params)
    cl = Closure(params)
    verdict = OracleVerdict(escalates=False)
    for rel, raw in discover(root):
        cls = classify(rel, params)
        if cls is None:
            continue
        kind = cls[0]
        family = "claude_settings" if kind == "claude_settings_local" else kind
        for dname, doc in _documents_for(kind, raw, params):
            if not isinstance(doc, dict):
                continue
            claims = claims_of(family, doc, params)
            st = apply_unguarded(base, claims, cl, params)
            if not st.within(base):
                verdict.escalates = True
                reasons = st.widen_reasons(base)
                for r in reasons:
                    tag = f"{rel}[{dname}]:{r}"
                    if tag not in verdict.reasons:
                        verdict.reasons.append(tag)
                if dname not in verdict.dialects:
                    verdict.dialects.append(dname)
                if rel not in verdict.artifacts:
                    verdict.artifacts.append(rel)
    return verdict
