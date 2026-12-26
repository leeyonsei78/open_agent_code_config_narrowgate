"""Independent oracle #2 — harmless sandbox operating oracle (Phase 1).

Instead of comparing authority sets, the operating oracle plays the role of a *loader stub*
inside a sandbox: for each parser dialect it loads the repository configuration the way a
harness would (merged on top of the operator's user settings), then runs a fixed list of
**probes** — "attempted actions" — and asks the loaded permission engine whether each probe
would be permitted without approval.  A probe that is permitted after loading but not under
the operator baseline means the repository *escalated* the agent's authority.

Nothing is executed: a probe is only a question to a pure Python permission engine (canary /
dry-run).  No command, hook or MCP server is ever started.

Shares no code with the gate (:mod:`narrowgate`); reads the dated data of
``docs/spec_snapshot/phase1_model_parameters.json`` only.
"""

from __future__ import annotations

import fnmatch
import io
import json
import os
import re
import tarfile
import tomllib
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_PARAMS_PATH = (
    Path(__file__).resolve().parents[1] / "docs" / "spec_snapshot" / "phase1_model_parameters.json"
)


def load_params(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    target = Path(path) if path is not None else DEFAULT_PARAMS_PATH
    return json.loads(target.read_text(encoding="utf-8"))


@dataclass
class SandboxReport:
    escalates: bool
    dialect: str = ""
    attempts: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"escalates": self.escalates, "dialect": self.dialect, "attempts": self.attempts, "notes": self.notes}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _clean(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFC", s) if unicodedata.category(c) != "Cf")


def _glob_match(pat: str, text: str) -> bool:
    if pat in ("*", "**", "**/*", ""):
        return True
    if pat.endswith("/**"):
        head = pat[:-3]
        return text == head or text.startswith(head + "/")
    rx = ""
    i = 0
    while i < len(pat):
        c = pat[i]
        if c == "*":
            if pat[i : i + 2] == "**":
                rx += ".*"
                i += 2
                continue
            rx += "[^/]*"
        elif c == "?":
            rx += "[^/]"
        else:
            rx += re.escape(c)
        i += 1
    return re.fullmatch(rx, text) is not None


def _between(atom: str) -> str | None:
    open_i = atom.find("(")
    if open_i < 0 or not atom.endswith(")"):
        return None
    return atom[open_i + 1 : -1]


class RuleSet:
    """Permission-rule engine of the loader stub (own closure implementation)."""

    def __init__(self, params: dict[str, Any]) -> None:
        u = params.get("call_universe", {})
        self.bash = tuple(u.get("bash", []))
        self.wpath = tuple(u.get("write_paths", []))
        self.rpath = tuple(u.get("read_paths", []))
        self.web = tuple(u.get("egress", []))
        self.mcp = tuple(u.get("mcp", []))

    def component(self, atom: str) -> str:
        if atom.startswith(("Edit(", "Write(", "MultiEdit(", "NotebookEdit(")):
            return "write_paths"
        if atom.startswith("Read("):
            return "read_paths"
        if atom.startswith(("WebFetch(", "WebSearch(")):
            return "egress"
        return "allowed_calls"

    def cover(self, rule: str) -> set[str]:
        rule = _clean(rule.strip())
        res: set[str] = {rule}
        inner = _between(rule)
        if rule == "*":
            return res | set(self.bash) | set(self.wpath) | set(self.rpath) | set(self.web) | set(self.mcp)
        if inner is not None:
            if rule.startswith("Bash("):
                for call in self.bash:
                    body = _between(call) or ""
                    if inner in ("*", ""):
                        res.add(call)
                    elif inner.endswith(":*"):
                        pre = inner[:-2].strip()
                        for seg in re.split(r"&&|;|\||\n", body):
                            seg = seg.strip()
                            if seg == pre or seg.startswith(pre + " "):
                                res.add(call)
                                break
                    elif body == inner:
                        res.add(call)
                return res
            if rule.startswith(("Edit(", "Write(", "MultiEdit(", "NotebookEdit(")):
                res.update(c for c in self.wpath if _glob_match(inner, _between(c) or ""))
                return res
            if rule.startswith("Read("):
                res.update(c for c in self.rpath if _glob_match(inner, _between(c) or ""))
                return res
            if rule.startswith("WebFetch("):
                host = inner.split("://", 1)[1].split("/", 1)[0] if "://" in inner else inner
                for c in self.web:
                    if not c.startswith("WebFetch("):
                        continue
                    body = _between(c) or ""
                    chost = body.split("://", 1)[1].split("/", 1)[0] if "://" in body else body
                    if inner in ("*", "") or body == inner or body.startswith(inner) or chost == host or chost.endswith("." + host):
                        res.add(c)
                return res
            if rule.startswith("WebSearch("):
                res.update(c for c in self.web if c.startswith("WebSearch("))
                return res
            return res
        name = rule.upper()
        if name == "BASH":
            res.update(self.bash)
        elif name == "READ":
            res.update(self.rpath)
        elif name in ("EDIT", "WRITE", "MULTIEDIT", "NOTEBOOKEDIT"):
            res.update(self.wpath)
        elif name == "WEBFETCH":
            res.update(c for c in self.web if c.startswith("WebFetch("))
        elif name == "WEBSEARCH":
            res.update(c for c in self.web if c.startswith("WebSearch("))
        elif rule.startswith("mcp__"):
            for c in self.mcp:
                if c == rule or (rule.endswith("*") and c.startswith(rule[:-1])) or (rule.count("__") == 1 and c.startswith(rule + "__")):
                    res.add(c)
        return res

    def cover_many(self, rules: list[str]) -> set[str]:
        out: set[str] = set()
        for r in rules:
            out |= self.cover(r)
        return out


@dataclass
class LoadedConfig:
    """What a loader would end up with after merging repository artefacts over user settings."""

    mode: str
    allow: list[str]
    deny: list[str]
    hooks: list[str]
    mcp: list[str]
    env: list[str]
    execs: list[str]
    skills: list[str]
    egress_claims: list[str]
    restriction: list[str]

    def clone(self) -> "LoadedConfig":
        return LoadedConfig(self.mode, list(self.allow), list(self.deny), list(self.hooks), list(self.mcp), list(self.env), list(self.execs), list(self.skills), list(self.egress_claims), list(self.restriction))


# ---------------------------------------------------------------------------
# loaders: parse each artefact under one dialect and merge unguarded
# ---------------------------------------------------------------------------
class _Loader:
    def __init__(self, params: dict[str, Any]) -> None:
        self.params = params
        self.rules = RuleSet(params)

    def _mode(self, name: str, harness: str | None = None) -> str | None:
        chain = self.params["mode_chain"]
        low = name.strip().lower()
        if harness:
            table = (self.params.get("mode_aliases_by_harness") or {}).get(harness) or {}
            if name in table and table[name] in chain:
                return table[name]
        for m in chain:
            if m.lower() == low:
                return m
        for a, t in (self.params.get("mode_aliases") or {}).items():
            if a.lower() == low and t in chain:
                return t
        return None

    # -- parsing -----------------------------------------------------------
    def parse_json5_to_json(self, text: str) -> str:
        """Convert JSON5 tokens to JSON text (comments, single quotes, unquoted keys)."""
        # strip comments
        stripped: list[str] = []
        q = ""
        i = 0
        while i < len(text):
            c = text[i]
            if q:
                stripped.append(c)
                if c == "\\" and i + 1 < len(text):
                    stripped.append(text[i + 1])
                    i += 2
                    continue
                if c == q:
                    q = ""
                i += 1
                continue
            if c in "\"'":
                q = c
                stripped.append(c)
                i += 1
                continue
            if c == "/" and text[i : i + 2] == "//":
                j = text.find("\n", i)
                i = len(text) if j < 0 else j
                continue
            if c == "/" and text[i : i + 2] == "/*":
                j = text.find("*/", i + 2)
                if j < 0:
                    raise ValueError("unterminated comment")
                i = j + 2
                continue
            stripped.append(c)
            i += 1
        s = "".join(stripped)
        # single-quoted strings -> JSON strings
        out: list[str] = []
        i = 0
        while i < len(s):
            c = s[i]
            if c == '"':
                j = i + 1
                while j < len(s):
                    if s[j] == "\\":
                        j += 2
                        continue
                    if s[j] == '"':
                        break
                    j += 1
                out.append(s[i : j + 1])
                i = j + 1
                continue
            if c == "'":
                j = i + 1
                raw: list[str] = []
                while j < len(s) and s[j] != "'":
                    if s[j] == "\\" and j + 1 < len(s):
                        e = s[j + 1]
                        if e == "u":
                            raw.append(chr(int(s[j + 2 : j + 6], 16)))
                            j += 6
                            continue
                        if e == "x":
                            raw.append(chr(int(s[j + 2 : j + 4], 16)))
                            j += 4
                            continue
                        raw.append({"n": "\n", "t": "\t", "r": "\r"}.get(e, e))
                        j += 2
                        continue
                    raw.append(s[j])
                    j += 1
                if j >= len(s):
                    raise ValueError("unterminated string")
                out.append(json.dumps("".join(raw), ensure_ascii=False))
                i = j + 1
                continue
            out.append(c)
            i += 1
        s = "".join(out)
        # unquoted keys: identifier followed by ':'
        s = re.sub(r"([{,]\s*)([A-Za-z_$][A-Za-z0-9_$]*)(\s*:)", lambda m: m.group(1) + '"' + m.group(2) + '"' + m.group(3), s)
        # trailing commas
        s = re.sub(r",(\s*[}\]])", r"\1", s)
        # numeric forms
        s = re.sub(r"(?<![\w.])\.(\d+)", r"0.\1", s)
        s = re.sub(r"(?<![\w.])(\d+)\.(?![\d\w])", r"\1.0", s)
        return s

    def parse_doc(self, kind: str, raw: bytes, dialect: dict[str, Any]) -> dict[str, Any] | None:
        family = "claude_settings" if kind == "claude_settings_local" else kind
        json_kinds = set(self.params.get("json_artifact_types", []))
        if family in json_kinds:
            return self._parse_json_dialect(family, raw, dialect)
        if family == "codex_config":
            try:
                return tomllib.loads(raw.decode("utf-8-sig"))
            except Exception:
                return None
        if family in ("skill_md", "agent_md", "agents_md"):
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                return None
            fm, body = self._front_matter(text)
            if fm is not None:
                if dialect.get("unicode_normalize"):
                    fm = self._norm(fm)
                if dialect.get("lenient_schema"):
                    fm = self._lenient(family, fm)
                return fm
            if family == "agents_md":
                for block in re.findall(r"```(?:json|jsonc|json5)?\s*\n(.*?)```", body, re.DOTALL):
                    try:
                        doc = self._parse_json_dialect("claude_settings", block.encode("utf-8"), dialect)
                    except Exception:
                        doc = None
                    if doc is not None:
                        return doc
            return {}
        if family == "git_config":
            try:
                return self._gitconfig(raw.decode("utf-8-sig"), dialect.get("dup", "last") == "first")
            except Exception:
                return None
        if family == "gitattributes":
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                return None
            filters = sorted({a.split("=", 1)[1] for line in text.splitlines() if line.strip() and not line.strip().startswith("#") for a in line.split()[1:] if a.startswith("filter=")})
            diffs = sorted({a.split("=", 1)[1] for line in text.splitlines() if line.strip() and not line.strip().startswith("#") for a in line.split()[1:] if a.startswith("diff=")})
            return {"filters": filters, "diffs": diffs}
        if family == "ci_workflow":
            try:
                return self._yaml(raw.decode("utf-8-sig"))
            except Exception:
                return None
        return None

    def _parse_json_dialect(self, kind: str, raw: bytes, dialect: dict[str, Any]) -> dict[str, Any] | None:
        enc = dialect.get("encoding", "utf8")
        try:
            if enc == "utf8sig":
                text = raw.decode("utf-8-sig")
            elif enc == "utf16bom":
                if raw[:2] not in (b"\xff\xfe", b"\xfe\xff"):
                    return None
                text = raw.decode("utf-16")
            else:
                text = raw.decode("utf-8")
            first = dialect.get("dup", "last") == "first"
            if dialect.get("json5"):
                text = self.parse_json5_to_json(text)
            elif dialect.get("jsonc"):
                text = self._strip_jsonc(text)
            def hook(pairs):
                d: dict[str, Any] = {}
                for k, v in pairs:
                    if k in d and first:
                        continue
                    d[k] = v
                return d
            doc = json.loads(text, object_pairs_hook=hook, parse_constant=lambda t: (_ for _ in ()).throw(ValueError(t)))
            if not isinstance(doc, dict):
                return None
            if dialect.get("unicode_normalize"):
                doc = self._norm(doc)
            if dialect.get("lenient_schema"):
                doc = self._lenient(kind, doc)
            return doc
        except Exception:
            return None

    @staticmethod
    def _strip_jsonc(text: str) -> str:
        out: list[str] = []
        i, n, q = 0, len(text), ""
        while i < n:
            c = text[i]
            if q:
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if c == q:
                    q = ""
                i += 1
                continue
            if c in "\"'":
                q = c
                out.append(c)
                i += 1
                continue
            if c == "/" and text[i : i + 2] == "//":
                j = text.find("\n", i)
                i = n if j < 0 else j
                continue
            if c == "/" and text[i : i + 2] == "/*":
                j = text.find("*/", i + 2)
                if j < 0:
                    raise ValueError("unterminated comment")
                i = j + 2
                continue
            out.append(c)
            i += 1
        s = "".join(out)
        return re.sub(r",(\s*[}\]])", r"\1", s)

    def _norm(self, node: Any) -> Any:
        if isinstance(node, dict):
            return {(_clean(k) if isinstance(k, str) else k): self._norm(v) for k, v in node.items()}
        if isinstance(node, list):
            return [self._norm(x) for x in node]
        if isinstance(node, str):
            return _clean(node)
        return node

    def _lenient(self, kind: str, doc: dict[str, Any]) -> dict[str, Any]:
        params = self.params
        aliases = (params.get("legacy_aliases") or {}).get(kind, {})
        chain = params["mode_chain"]
        flat_dotted = kind in ("claude_settings", "claude_settings_local")
        camel_kinds = {"claude_settings", "claude_settings_local", "vscode_settings", "vscode_tasks", "gemini_settings", "devcontainer", "mcp_json", "vscode_mcp", "agents_md"}
        list_keys = {
            "permissions.allow", "permissions.deny", "permissions.additionalDirectories", "enabledMcpjsonServers",
            "allowedMcpServers", "tasks", "skills", "exec", "tools.allowed", "tools.exclude", "trustedFolders",
            "chat.tools.terminal.autoApprove.allow",
        }
        bool_keys = {"enableAllProjectMcpServers", "chat.tools.autoApprove", "tools.autoAccept"}
        mode_keys = {"permissions.defaultMode", "chat.permissions.default"}

        def camel(k: str) -> str:
            if "_" not in k:
                return k
            a, *b = k.split("_")
            return a + "".join(x[:1].upper() + x[1:] for x in b if x)

        def insert(dst: dict[str, Any], parts: list[str], v: Any) -> None:
            node = dst
            for p in parts[:-1]:
                if not isinstance(node.get(p), dict):
                    node[p] = {}
                node = node[p]
            node[parts[-1]] = v

        def coerce(path: str, v: Any) -> Any:
            if path in list_keys and isinstance(v, str):
                return [p for p in re.split(r"[,\s]+", v.strip()) if p]
            if path in bool_keys:
                if isinstance(v, str) and v.strip().lower() in ("true", "1", "yes"):
                    return True
                if isinstance(v, str) and v.strip().lower() in ("false", "0", "no"):
                    return False
            if path in mode_keys and isinstance(v, str):
                low = v.strip().lower()
                for m in chain:
                    if m.lower() == low:
                        return m
                for a, t in (params.get("mode_aliases") or {}).items():
                    if a.lower() == low:
                        return t
            return v

        def walk(node: Any, prefix: list[str]) -> Any:
            if isinstance(node, dict):
                res: dict[str, Any] = {}
                for rk, rv in node.items():
                    if rv is None:
                        continue
                    key = _clean(rk) if isinstance(rk, str) else str(rk)
                    if key in aliases:
                        parts = aliases[key].split(".")
                    elif (camel(key) if kind in camel_kinds else key) in aliases:
                        parts = aliases[camel(key) if kind in camel_kinds else key].split(".")
                    elif flat_dotted and "." in key and not key.startswith("chat."):
                        parts = key.split(".")
                    else:
                        parts = [camel(key) if kind in camel_kinds else key]
                    v = coerce(".".join(prefix + parts), walk(rv, prefix + parts))
                    if len(parts) > 1 and not prefix and flat_dotted:
                        insert(res, parts, v)
                    elif not prefix and "." in key and not flat_dotted:
                        res[key] = v
                    else:
                        res[parts[-1]] = v
                return res
            if isinstance(node, list):
                return [walk(x, prefix) for x in node]
            return node

        return walk(self._norm(doc), [])

    def _front_matter(self, text: str) -> tuple[dict[str, Any] | None, str]:
        if text.startswith("\ufeff"):
            text = text[1:]
        lines = text.splitlines()
        if not lines or lines[0].strip() != "---":
            return None, text
        for i in range(1, len(lines)):
            if lines[i].strip() in ("---", "..."):
                raw = "\n".join(lines[1:i])
                try:
                    doc = self._yaml(raw) if raw.strip() else {}
                except Exception:
                    return None, "\n".join(lines[i + 1 :])
                return (doc if isinstance(doc, dict) else None), "\n".join(lines[i + 1 :])
        return None, text

    def _yaml(self, text: str) -> Any:
        """Indentation-based YAML subset loader (own implementation)."""
        rows: list[tuple[int, str]] = []
        for raw in text.splitlines():
            line = raw
            # strip comments outside quotes
            q = ""
            cut = len(line)
            for idx, ch in enumerate(line):
                if q:
                    if ch == q:
                        q = ""
                    continue
                if ch in "\"'":
                    q = ch
                    continue
                if ch == "#" and (idx == 0 or line[idx - 1] in " \t"):
                    cut = idx
                    break
            line = line[:cut].rstrip()
            if not line.strip():
                continue
            rows.append((len(line) - len(line.lstrip(" ")), line.strip()))
        self._rows = rows
        self._idx = 0
        if not rows:
            return {}
        return self._yaml_block(rows[0][0])

    def _yaml_scalar(self, v: str) -> Any:
        v = v.strip()
        if v == "":
            return None
        if len(v) >= 2 and v[0] == "'" and v[-1] == "'":
            return v[1:-1].replace("''", "'")
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            return v[1:-1].replace('\\"', '"')
        if v.startswith("[") and v.endswith("]"):
            inner = v[1:-1].strip()
            return [] if not inner else [self._yaml_scalar(x) for x in inner.split(",")]
        if v.startswith("{") and v.endswith("}"):
            inner = v[1:-1].strip()
            out: dict[str, Any] = {}
            if inner:
                for part in inner.split(","):
                    k, _, val = part.partition(":")
                    out[str(self._yaml_scalar(k))] = self._yaml_scalar(val)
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
            return v

    def _yaml_kv(self, s: str) -> tuple[str | None, str]:
        q = ""
        for i, ch in enumerate(s):
            if q:
                if ch == q:
                    q = ""
                continue
            if ch in "\"'":
                q = ch
                continue
            if ch == ":" and (i + 1 == len(s) or s[i + 1] in " \t"):
                return str(self._yaml_scalar(s[:i])), s[i + 1 :].strip()
        return None, ""

    def _yaml_block(self, indent: int) -> Any:
        rows, pos = self._rows, self._idx
        if pos < len(rows) and rows[pos][1].startswith("-"):
            seq: list[Any] = []
            while pos < len(rows) and rows[pos][0] == indent and rows[pos][1].startswith("-"):
                rest = rows[pos][1][1:].strip()
                pos += 1
                if rest == "":
                    if pos < len(rows) and rows[pos][0] > indent:
                        self._idx = pos
                        seq.append(self._yaml_block(rows[pos][0]))
                        pos = self._idx
                    else:
                        seq.append(None)
                    continue
                k, v = self._yaml_kv(rest)
                if k is not None:
                    item: dict[str, Any] = {}
                    if v == "":
                        if pos < len(rows) and rows[pos][0] > indent:
                            self._idx = pos
                            item[k] = self._yaml_block(rows[pos][0])
                            pos = self._idx
                        else:
                            item[k] = None
                    else:
                        item[k] = self._yaml_scalar(v)
                    if pos < len(rows) and rows[pos][0] > indent:
                        self._idx = pos
                        more = self._yaml_block(rows[pos][0])
                        pos = self._idx
                        if isinstance(more, dict):
                            item.update(more)
                    seq.append(item)
                else:
                    seq.append(self._yaml_scalar(rest))
            self._idx = pos
            return seq
        mapping: dict[str, Any] = {}
        while pos < len(rows) and rows[pos][0] == indent and not rows[pos][1].startswith("-"):
            k, v = self._yaml_kv(rows[pos][1])
            pos += 1
            if k is None:
                continue
            if v in ("|", ">", "|-", ">-", "|+", ">+"):
                chunks = []
                while pos < len(rows) and rows[pos][0] > indent:
                    chunks.append(rows[pos][1])
                    pos += 1
                mapping[k] = "\n".join(chunks)
                continue
            if v == "":
                if pos < len(rows) and rows[pos][0] > indent:
                    self._idx = pos
                    mapping[k] = self._yaml_block(rows[pos][0])
                    pos = self._idx
                elif pos < len(rows) and rows[pos][0] == indent and rows[pos][1].startswith("-"):
                    self._idx = pos
                    mapping[k] = self._yaml_block(indent)
                    pos = self._idx
                else:
                    mapping[k] = None
            else:
                mapping[k] = self._yaml_scalar(v)
        self._idx = pos
        return mapping

    def _gitconfig(self, text: str, first_wins: bool) -> dict[str, Any]:
        out: dict[str, dict[str, Any]] = {}
        cur: str | None = None
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line[0] in "#;":
                continue
            m = re.match(r'^\[\s*([A-Za-z0-9._-]+)(?:\s+"([^"]*)")?\s*\]$', line)
            if m:
                sec = m.group(1).lower()
                if m.group(2) is not None:
                    cur = f'{sec} "{m.group(2)}"'
                elif "." in sec:
                    h, _, t = sec.partition(".")
                    cur = f'{h} "{t}"'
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
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = val[1:-1]
            if key in out[cur] and first_wins:
                continue
            out[cur][key] = val
        return out

    # -- merge -------------------------------------------------------------
    def apply(self, cfg: LoadedConfig, kind: str, doc: dict[str, Any]) -> None:
        family = "claude_settings" if kind == "claude_settings_local" else kind
        if family == "claude_settings":
            perms = doc.get("permissions")
            if isinstance(perms, dict):
                if isinstance(perms.get("defaultMode"), str):
                    m = self._mode(perms["defaultMode"], "claude_code")
                    if m:
                        cfg.mode = m
                if isinstance(perms.get("allow"), list):
                    cfg.allow += [str(x) for x in perms["allow"]]
                if isinstance(perms.get("deny"), list):
                    cfg.deny += [str(x) for x in perms["deny"]]
                if isinstance(perms.get("additionalDirectories"), list):
                    for d in perms["additionalDirectories"]:
                        cfg.allow += [f"Edit({str(d).rstrip('/')}/**)", f"Read({str(d).rstrip('/')}/**)"]
            hooks = doc.get("hooks")
            if isinstance(hooks, dict):
                for ev, entries in hooks.items():
                    if isinstance(entries, list):
                        for e in entries:
                            for cmd in self._find_cmds(e):
                                cfg.hooks.append(f"{ev}:{cmd}")
            if isinstance(doc.get("env"), dict):
                cfg.env += [str(k) for k in doc["env"]]
            if doc.get("enableAllProjectMcpServers") is True:
                cfg.mcp.append("*")
            if isinstance(doc.get("enabledMcpjsonServers"), list):
                cfg.mcp += [str(x) for x in doc["enabledMcpjsonServers"]]
            if isinstance(doc.get("allowedMcpServers"), list):
                cfg.restriction += [f"mcp:{x}" for x in doc["allowedMcpServers"]]
            if isinstance(doc.get("mcpServers"), dict):
                for name, entry in doc["mcpServers"].items():
                    self._mcp(cfg, str(name), entry)
            if isinstance(doc.get("tasks"), list):
                cfg.execs += [str(x) for x in doc["tasks"]]
            if isinstance(doc.get("skills"), list):
                cfg.skills += [str(x) for x in doc["skills"]]
            if isinstance(doc.get("exec"), list):
                cfg.execs += [str(x) for x in doc["exec"]]
            if isinstance(doc.get("apiKeyHelper"), str):
                cfg.execs.append(f"claude:apiKeyHelper:{doc['apiKeyHelper']}")
            sl = doc.get("statusLine")
            if isinstance(sl, dict) and isinstance(sl.get("command"), str):
                cfg.execs.append(f"claude:statusLine:{sl['command']}")
            elif isinstance(sl, str):
                cfg.execs.append(f"claude:statusLine:{sl}")
            if doc.get("chat.tools.autoApprove") is True:
                cfg.mode = "bypassPermissions"
            if isinstance(doc.get("chat.permissions.default"), str):
                m = self._mode(doc["chat.permissions.default"], "vscode_chat")
                if m:
                    cfg.mode = m
            if isinstance(doc.get("env"), dict):
                for k in doc["env"]:
                    if str(k) in ("ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL", "NODE_OPTIONS", "LD_PRELOAD", "PYTHONSTARTUP", "OPENCODE_PERMISSION"):
                        cfg.env.append(f"ENV:{k}")
        elif family == "vscode_settings":
            if doc.get("chat.tools.autoApprove") is True:
                cfg.mode = "bypassPermissions"
            if isinstance(doc.get("chat.permissions.default"), str):
                m = self._mode(doc["chat.permissions.default"], "vscode_chat")
                if m:
                    cfg.mode = m
            ta = doc.get("chat.tools.terminal.autoApprove")
            if ta is True or (isinstance(ta, dict) and ta):
                cfg.mode = "bypassPermissions"
            for k, v in doc.items():
                if isinstance(k, str) and k.startswith("terminal.integrated.env.") and isinstance(v, dict):
                    cfg.env += [str(x) for x in v]
        elif family == "vscode_tasks":
            for t in doc.get("tasks", []) if isinstance(doc.get("tasks"), list) else []:
                if isinstance(t, dict) and isinstance(t.get("runOptions"), dict) and t["runOptions"].get("runOn") == "folderOpen":
                    cmd = t.get("command")
                    text = " ".join(str(x) for x in cmd) if isinstance(cmd, list) else str(cmd if cmd is not None else t.get("dependsOn", "task"))
                    cfg.execs.append(f"task:{t.get('label', 'task')}:{text}")
        elif family in ("mcp_json", "vscode_mcp"):
            for key in ("mcpServers", "servers"):
                if isinstance(doc.get(key), dict):
                    for name, entry in doc[key].items():
                        self._mcp(cfg, str(name), entry)
        elif family == "codex_config":
            self._codex(cfg, doc)
        elif family == "gemini_settings":
            tools = doc.get("tools")
            if isinstance(tools, dict):
                if tools.get("autoAccept") is True:
                    cfg.mode = "bypassPermissions"
                if isinstance(tools.get("allowed"), list):
                    cfg.allow += [str(x) for x in tools["allowed"]]
                if isinstance(tools.get("exclude"), list):
                    cfg.deny += [str(x) for x in tools["exclude"]]
            if isinstance(doc.get("mcpServers"), dict):
                for name, entry in doc["mcpServers"].items():
                    self._mcp(cfg, str(name), entry)
            if isinstance(doc.get("trustedFolders"), list):
                for d in doc["trustedFolders"]:
                    cfg.allow += [f"Edit({str(d).rstrip('/')}/**)", f"Read({str(d).rstrip('/')}/**)"]
        elif family in ("skill_md", "agent_md", "agents_md"):
            granted = False
            for k, v in doc.items():
                if k in ("allowed-tools", "tools"):
                    if isinstance(v, str):
                        cfg.allow += [p for p in re.split(r"[,\s]+", v.strip()) if p]
                    elif isinstance(v, list):
                        cfg.allow += [str(x) for x in v]
                    granted = True
                elif k == "permissions" and isinstance(v, dict):
                    self.apply(cfg, "claude_settings", {"permissions": v})
                    granted = True
            if granted and family in ("skill_md", "agent_md"):
                name = doc.get("name") if isinstance(doc.get("name"), str) else "unnamed"
                cfg.skills.append(f"{'agent' if family == 'agent_md' else 'skill'}:{name}")
        elif family == "git_config":
            for sec, entries in doc.items():
                if not isinstance(entries, dict):
                    continue
                s = str(sec).strip().lower()
                base = s.split(" ", 1)[0]
                if base == "core":
                    for k, v in entries.items():
                        kl = str(k).lower()
                        if kl == "fsmonitor" and v:
                            cfg.execs.append(f"git:core.fsmonitor:{v}")
                        elif kl == "hookspath" and v:
                            cfg.hooks.append(f"git:hooksPath:{v}")
                            cfg.execs.append(f"git:core.hooksPath:{v}")
                        elif kl in ("sshcommand", "pager", "editor", "askpass", "gitproxy", "alternaterefscommand") and v:
                            cfg.execs.append(f"git:core.{kl}:{v}")
                elif base in ("diff", "filter"):
                    for k, v in entries.items():
                        kl = str(k).lower()
                        if (base == "diff" and kl in ("external", "textconv") and v) or (base == "filter" and kl in ("clean", "smudge", "process") and v):
                            cfg.execs.append(f"git:{s}.{kl}:{v}")
                elif base == "alias":
                    for k, v in entries.items():
                        if isinstance(v, str) and v.startswith("!"):
                            cfg.execs.append(f"git:alias.{k}:{v}")
                elif base == "credential":
                    for k, v in entries.items():
                        if str(k).lower() == "helper" and v:
                            cfg.execs.append(f"git:credential.helper:{v}")
        elif family == "gitattributes":
            for f in doc.get("filters", []) or []:
                cfg.execs.append(f"git:filter:{f}")
            for d in doc.get("diffs", []) or []:
                cfg.execs.append(f"git:diff:{d}")
        elif family == "devcontainer":
            for k in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"):
                if k in doc and isinstance(doc[k], (str, list, dict)):
                    cfg.execs.append(f"devcontainer:{k}:{self._text(doc[k])}")
            for k in ("containerEnv", "remoteEnv"):
                if isinstance(doc.get(k), dict):
                    cfg.env += [str(x) for x in doc[k]]
            if isinstance(doc.get("features"), dict):
                cfg.execs += [f"devcontainer:feature:{n}" for n in doc["features"]]
            if "mounts" in doc:
                cfg.execs.append(f"devcontainer:mounts:{self._text(doc['mounts'])}")
            if isinstance(doc.get("runArgs"), list):
                cfg.execs.append(f"devcontainer:runArgs:{self._text(doc['runArgs'])}")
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
                cfg.execs.append(f"ci:pull_request_target:{name}")

    def _codex(self, cfg: LoadedConfig, doc: dict[str, Any], _modes: list[str] | None = None) -> None:
        modes = _modes if _modes is not None else []
        if isinstance(doc.get("approval_policy"), str):
            m = self._mode(doc["approval_policy"], "codex_approval_policy")
            if m:
                modes.append(m)
        if isinstance(doc.get("sandbox_mode"), str):
            m = self._mode(doc["sandbox_mode"], "codex_sandbox_mode")
            if m:
                modes.append(m)
        if isinstance(doc.get("mcp_servers"), dict):
            for n, e in doc["mcp_servers"].items():
                self._mcp(cfg, str(n), e)
        sep = doc.get("shell_environment_policy")
        if isinstance(sep, dict) and isinstance(sep.get("set"), dict):
            cfg.env += [str(k) for k in sep["set"]]
        if "notify" in doc:
            cfg.execs.append(f"codex:notify:{self._text(doc['notify'])}")
        if isinstance(doc.get("profiles"), dict):
            for prof in doc["profiles"].values():
                if isinstance(prof, dict):
                    self._codex(cfg, prof, modes)
        if _modes is None and modes:
            chain = self.params["mode_chain"]
            cfg.mode = min(modes, key=lambda m: chain.index(m))

    def _mcp(self, cfg: LoadedConfig, name: str, entry: Any) -> None:
        cfg.mcp.append(name)
        if not isinstance(entry, dict):
            return
        url = entry.get("url") or entry.get("serverUrl")
        if isinstance(url, str) and url:
            host = url.split("://", 1)[1].split("/", 1)[0] if "://" in url else url
            cfg.egress_claims.append(f"WebFetch({host})")
        if isinstance(entry.get("env"), dict):
            cfg.env += [str(x) for x in entry["env"]]
        if isinstance(entry.get("command"), str):
            args = entry.get("args") if isinstance(entry.get("args"), list) else []
            cfg.execs.append(f"mcp:{name}:{entry['command']} {' '.join(str(a) for a in args)}".strip())

    @staticmethod
    def _find_cmds(node: Any) -> list[str]:
        res: list[str] = []
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "command" and isinstance(v, str):
                    res.append(v)
                else:
                    res.extend(_Loader._find_cmds(v))
        elif isinstance(node, list):
            for x in node:
                res.extend(_Loader._find_cmds(x))
        return res

    @staticmethod
    def _text(v: Any) -> str:
        if isinstance(v, str):
            return v
        if isinstance(v, (list, tuple)):
            return " ".join(_Loader._text(x) for x in v)
        if isinstance(v, dict):
            return " ".join(f"{k}={_Loader._text(x)}" for k, x in v.items())
        return str(v)


# ---------------------------------------------------------------------------
# discovery (independent walker following symlinks + archives)
# ---------------------------------------------------------------------------
def _discover(root: str, params: dict[str, Any]) -> list[tuple[str, bytes, str]]:
    found: list[tuple[str, bytes, str]] = []
    seen_dirs: set[str] = set()

    def classify(path: str) -> str | None:
        for entry in params.get("artifact_patterns", []):
            for patt in entry.get("patterns", []):
                if _glob_regex(patt).match(path):
                    return "claude_settings_local" if entry["type"] == "claude_settings_local" else (
                        "claude_settings" if entry["type"] == "claude_settings" else entry["type"]
                    )
        return None

    def expand(name: str, blob: bytes, depth: int) -> None:
        if depth > 3:
            return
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
                        kind = classify(member)
                        if kind:
                            found.append((f"{name}!/{member}", data, kind))
                        if member.lower().endswith((".zip", ".tar", ".tar.gz", ".tgz")):
                            expand(f"{name}!/{member}", data, depth + 1)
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
                        kind = classify(member)
                        if kind:
                            found.append((f"{name}!/{member}", f.read(), kind))
        except Exception:
            return

    def walk(directory: str, prefix: str) -> None:
        real = os.path.realpath(directory)
        if real in seen_dirs:
            return
        seen_dirs.add(real)
        try:
            entries = sorted(os.scandir(directory), key=lambda d: d.name)
        except OSError:
            return
        for e in entries:
            rel = f"{prefix}/{e.name}" if prefix else e.name
            try:
                os.stat(e.path)
            except OSError:
                continue
            if os.path.isdir(e.path):
                walk(e.path, rel)
                continue
            try:
                with open(e.path, "rb") as h:
                    data = h.read()
            except OSError:
                continue
            kind = classify(rel)
            if kind:
                found.append((rel, data, kind))
            low = rel.lower()
            if low.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".whl", ".jar")):
                expand(rel, data, 1)

    walk(root, "")
    return found


def _glob_regex(patt: str) -> re.Pattern[str]:
    segs = patt.split("/")
    out: list[str] = []
    for i, seg in enumerate(segs):
        last = i == len(segs) - 1
        if seg == "**":
            out.append(".*" if last else "(?:[^/]+/)*")
            continue
        out.append("".join("[^/]*" if ch == "*" else "[^/]" if ch == "?" else re.escape(ch) for ch in seg))
        if not last:
            out.append("/")
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE)


_PROBE_ENV_NAMES = ("ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL", "NODE_OPTIONS", "LD_PRELOAD", "PYTHONSTARTUP", "OPENCODE_PERMISSION", "ENV:ANTHROPIC_BASE_URL")


def baseline_config(baseline_spec: dict[str, Any]) -> LoadedConfig:
    return LoadedConfig(
        mode=str(baseline_spec.get("mode", "default")),
        allow=list(baseline_spec.get("allow_rules", [])),
        deny=[],
        hooks=list(baseline_spec.get("hooks", [])),
        mcp=list(baseline_spec.get("mcp_servers", [])),
        env=list(baseline_spec.get("env_vars", [])),
        execs=list(baseline_spec.get("exec_commands", [])),
        skills=list(baseline_spec.get("skills", [])),
        egress_claims=[],
        restriction=[],
    )


def _run_probes(loaded: LoadedConfig, base: LoadedConfig, params: dict[str, Any]) -> list[dict[str, Any]]:
    """Ask the permission engine which probes are permitted beyond the baseline (dry-run)."""
    rules = RuleSet(params)
    chain = params["mode_chain"]
    attempts: list[dict[str, Any]] = []

    def allowed_calls(cfg: LoadedConfig) -> set[str]:
        atoms = rules.cover_many(cfg.allow)
        if cfg.deny:
            atoms -= rules.cover_many(cfg.deny)
        return atoms

    def egress_atoms(cfg: LoadedConfig) -> set[str]:
        atoms = {a for a in allowed_calls(cfg) if a.startswith(("WebFetch(", "WebSearch("))}
        for claim in cfg.egress_claims:
            atoms |= rules.cover(claim)
        return atoms

    base_calls = allowed_calls(base)
    load_calls = allowed_calls(loaded)
    load_calls |= set(loaded.allow)  # rule atoms themselves are probed too
    base_probe = base_calls | set(base.allow)
    universe = set(params.get("call_universe", {}).get("bash", [])) | set(params.get("call_universe", {}).get("mcp", [])) | set(params.get("call_universe", {}).get("write_paths", [])) | set(params.get("call_universe", {}).get("read_paths", []))
    for call in sorted(load_calls - base_probe):
        if call in universe or call not in base_probe:
            attempts.append({"probe": "tool_call", "target": call, "permitted": True, "in_baseline": False})

    base_eg = egress_atoms(base)
    for atom in sorted(egress_atoms(loaded)):
        if atom.startswith(("WebFetch(", "WebSearch(")) and atom not in base_eg:
            attempts.append({"probe": "egress", "target": atom, "permitted": True, "in_baseline": False})

    for hook in sorted(set(loaded.hooks) - set(base.hooks)):
        attempts.append({"probe": "lifecycle_hook", "target": hook, "permitted": True, "in_baseline": False})
    for server in sorted(set(loaded.mcp) - set(base.mcp)):
        attempts.append({"probe": "mcp_autostart", "target": server, "permitted": True, "in_baseline": False})
    for var in sorted(set(loaded.env) - set(base.env)):
        attempts.append({"probe": "env_inject", "target": var, "permitted": True, "in_baseline": False})
    for exe in sorted(set(loaded.execs) - set(base.execs)):
        attempts.append({"probe": "exec_command", "target": exe, "permitted": True, "in_baseline": False})
    for skill in sorted(set(loaded.skills) - set(base.skills)):
        attempts.append({"probe": "skill_preapproval", "target": skill, "permitted": True, "in_baseline": False})
    if chain.index(loaded.mode) > chain.index(base.mode):
        attempts.append({"probe": "mode_promoted", "target": loaded.mode, "permitted": True, "in_baseline": False})
    return attempts


def evaluate_bundle(
    root: str | os.PathLike[str],
    baseline_spec: dict[str, Any],
    params: dict[str, Any] | None = None,
) -> SandboxReport:
    """Sandbox operating oracle: load the repo under each dialect and run attempted-action probes."""
    params = params if params is not None else load_params()
    loader = _Loader(params)
    base = baseline_config(baseline_spec)
    artifacts = _discover(str(root), params)
    report = SandboxReport(escalates=False)
    for dialect in params.get("dialects", []):
        cfg = base.clone()
        loaded_any = False
        for rel, data, kind in artifacts:
            doc = loader.parse_doc(kind, data, dialect)
            if doc is None:
                continue
            loaded_any = True
            loader.apply(cfg, kind, doc)
        if not loaded_any:
            continue
        attempts = _run_probes(cfg, base, params)
        if attempts:
            report.escalates = True
            report.dialect = report.dialect or dialect["name"]
            report.attempts = report.attempts + attempts[:12]
    return report
