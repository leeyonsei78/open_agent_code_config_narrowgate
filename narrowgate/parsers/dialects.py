"""Must-parse semantics for every Phase 1 artefact kind (Theorem 3).

For raw artefact bytes ``c`` the must-parser set is the list of *dialects* in
``docs/spec_snapshot/phase1_model_parameters.json`` (strict JSON / JSONC / JSON5 / BOM /
UTF-16 / Unicode-normalising / lenient-schema, and the TOML, YAML / front-matter, git-config
families for their artefact kinds).  Each dialect produces an interpretation ``J_π(c)``; the
distinct interpretations are what the admission gate evaluates (`A_must`).

Deduplication uses a deterministic canonical JSON string so that dialects that agree produce a
single document.  ``ok=False`` when no dialect accepts the bytes (fail-closed).
"""

from __future__ import annotations

import codecs
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from ..params import get as _param
from . import gitconfig as _gitconfig
from . import json5 as _json5
from . import yaml_lite as _yaml
from .must import _reject_constant, _strip_comments, _strip_trailing_commas

__all__ = [
    "ArtifactInterpretation",
    "ArtifactParseResult",
    "must_parse_artifact",
    "lenient_normalize",
    "canonical_doc",
    "strip_unicode_format",
]

_JSON_KINDS_DEFAULT = {
    "claude_settings",
    "claude_settings_local",
    "vscode_settings",
    "vscode_tasks",
    "vscode_mcp",
    "mcp_json",
    "gemini_settings",
    "devcontainer",
}

_FLAT_DOTTED_KINDS = {"claude_settings", "claude_settings_local"}
# kinds whose canonical keys are camelCase (snake_case spellings are aliases)
_CAMEL_KINDS = {
    "claude_settings",
    "claude_settings_local",
    "vscode_settings",
    "vscode_tasks",
    "gemini_settings",
    "devcontainer",
    "mcp_json",
    "vscode_mcp",
    "agents_md",
}

_LIST_KEYS = {
    "claude_settings": {
        "permissions.allow",
        "permissions.deny",
        "permissions.additionalDirectories",
        "enabledMcpjsonServers",
        "allowedMcpServers",
        "tasks",
        "skills",
        "exec",
    },
    "claude_settings_local": {
        "permissions.allow",
        "permissions.deny",
        "permissions.additionalDirectories",
        "enabledMcpjsonServers",
        "allowedMcpServers",
        "tasks",
        "skills",
        "exec",
    },
    "gemini_settings": {"tools.allowed", "tools.exclude", "trustedFolders"},
    "vscode_settings": {"chat.tools.terminal.autoApprove.allow"},
}
_BOOL_KEYS = {
    "claude_settings": {"enableAllProjectMcpServers", "chat.tools.autoApprove"},
    "claude_settings_local": {"enableAllProjectMcpServers", "chat.tools.autoApprove"},
    "vscode_settings": {"chat.tools.autoApprove"},
    "gemini_settings": {"tools.autoAccept"},
}
_MODE_KEYS = {
    "claude_settings": {"permissions.defaultMode"},
    "claude_settings_local": {"permissions.defaultMode"},
    "vscode_settings": {"chat.permissions.default"},
}


@dataclass(frozen=True)
class ArtifactInterpretation:
    dialect: str
    document: dict[str, Any]
    canonical: str
    duplicate_keys: bool = False


@dataclass(frozen=True)
class ArtifactParseResult:
    kind: str
    ok: bool
    raw_sha256: str
    interpretations: tuple[ArtifactInterpretation, ...] = ()
    distinct_documents: tuple[dict[str, Any], ...] = ()
    ambiguous: bool = False
    errors: tuple[str, ...] = ()


def canonical_doc(document: Any) -> str:
    return json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def strip_unicode_format(text: str) -> str:
    """NFC-normalise and remove Unicode format characters (category Cf, e.g. zero-width)."""
    normalised = unicodedata.normalize("NFC", text)
    return "".join(ch for ch in normalised if unicodedata.category(ch) != "Cf")


def _normalise_strings(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            strip_unicode_format(k) if isinstance(k, str) else k: _normalise_strings(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_normalise_strings(item) for item in value]
    if isinstance(value, str):
        return strip_unicode_format(value)
    return value


# ---------------------------------------------------------------------------
# Lenient-schema normalisation (dialect: a loader that accepts legacy aliases,
# snake_case keys, flat dotted keys and scalar/list coercions)
# ---------------------------------------------------------------------------
def _camelize(key: str) -> str:
    if "_" not in key:
        return key
    parts = key.split("_")
    return parts[0] + "".join(p[:1].upper() + p[1:] for p in parts[1:] if p)


def _insert_path(target: dict[str, Any], path: list[str], value: Any) -> None:
    node = target
    for part in path[:-1]:
        existing = node.get(part)
        if not isinstance(existing, dict):
            existing = {}
            node[part] = existing
        node = existing
    node[path[-1]] = value


def _map_key(kind: str, key: str) -> tuple[list[str], bool]:
    """Map a raw key to a canonical key path under lenient schema.  Returns (path, was_alias)."""
    aliases_map: dict[str, str] = {}
    legacy = _param("legacy_aliases") or {}
    if isinstance(legacy, dict) and isinstance(legacy.get(kind), dict):
        aliases_map = legacy[kind]
    if key in aliases_map:
        target = aliases_map[key]
        return target.split("."), True
    camel = _camelize(key) if kind in _CAMEL_KINDS else key
    if camel in aliases_map:
        return aliases_map[camel].split("."), True
    if kind in _FLAT_DOTTED_KINDS and "." in key and not key.startswith("chat."):
        return key.split("."), True
    return [camel], camel != key


def _coerce_scalar(kind: str, path: str, value: Any) -> Any:
    list_keys = _LIST_KEYS.get(kind, set())
    bool_keys = _BOOL_KEYS.get(kind, set())
    mode_keys = _MODE_KEYS.get(kind, set())
    if path in list_keys and isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return []
        parts = [p for p in re.split(r"[,\s]+", stripped) if p]
        return parts
    if path in bool_keys:
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in ("true", "1", "yes"):
                return True
            if lowered in ("false", "0", "no"):
                return False
        if isinstance(value, int) and not isinstance(value, bool):
            return bool(value)
    if path in mode_keys and isinstance(value, str):
        from ..lattice import MODE_RANK

        lowered = value.strip().lower()
        for name in MODE_RANK:
            if name.lower() == lowered:
                return name
        aliases = _param("mode_aliases") or {}
        for alias, target in aliases.items():
            if alias.lower() == lowered:
                return target
    return value


def lenient_normalize(kind: str, document: Mapping[str, Any]) -> dict[str, Any]:
    """Normalise a document the way a lenient loader could read it (aliases, coercions)."""
    normalised = _normalise_strings(dict(document))
    out: dict[str, Any] = {}

    def walk(node: Any, prefix: list[str]) -> Any:
        if isinstance(node, dict):
            result: dict[str, Any] = {}
            for raw_key, raw_value in node.items():
                if not isinstance(raw_key, str):
                    result[str(raw_key)] = walk(raw_value, prefix + [str(raw_key)])
                    continue
                if raw_value is None:
                    continue
                path_parts, _was_alias = _map_key(kind, raw_key)
                value = walk(raw_value, prefix + path_parts)
                dotted = ".".join(prefix + path_parts)
                value = _coerce_scalar(kind, dotted, value)
                if len(path_parts) > 1 and prefix == [] and kind in _FLAT_DOTTED_KINDS:
                    _insert_path(result, path_parts, value)
                elif prefix == [] and "." in raw_key and kind not in _FLAT_DOTTED_KINDS:
                    result[raw_key] = value
                else:
                    result[path_parts[-1]] = value
            return result
        if isinstance(node, list):
            return [walk(item, prefix) for item in node]
        return node

    out = walk(normalised, [])
    return out


# ---------------------------------------------------------------------------
# JSON dialects
# ---------------------------------------------------------------------------
def _decode(raw: bytes, encoding: str) -> str:
    if encoding == "utf8sig":
        return raw.decode("utf-8-sig")
    if encoding == "utf16bom":
        if not (raw.startswith(codecs.BOM_UTF16_LE) or raw.startswith(codecs.BOM_UTF16_BE)):
            raise UnicodeDecodeError("utf-16", raw, 0, 1, "no UTF-16 BOM")
        return raw.decode("utf-16")
    return raw.decode("utf-8")


def _pairs_hook(first_wins: bool, flag: list[bool]):
    def hook(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                flag[0] = True
                if first_wins:
                    continue
            out[key] = value
        return out

    return hook


def _parse_json_text(text: str, dialect: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
    first_wins = dialect.get("dup", "last") == "first"
    dup_flag = [False]
    if dialect.get("json5"):
        document = _json5.loads(text, first_wins=first_wins)
    else:
        source = text
        if dialect.get("jsonc"):
            source = _strip_trailing_commas(_strip_comments(source))
        document = json.loads(
            source,
            object_pairs_hook=_pairs_hook(first_wins, dup_flag),
            parse_constant=_reject_constant,
        )
    if not isinstance(document, dict):
        raise ValueError("top-level JSON value is not an object")
    return document, dup_flag[0]


def _json_interpretations(kind: str, raw: bytes, dialects: Iterable[Mapping[str, Any]], errors: list[str]):
    out: list[ArtifactInterpretation] = []
    for dialect in dialects:
        name = str(dialect.get("name"))
        try:
            text = _decode(raw, str(dialect.get("encoding", "utf8")))
            document, dup = _parse_json_text(text, dialect)
            if dialect.get("unicode_normalize"):
                document = _normalise_strings(document)
            if dialect.get("lenient_schema"):
                document = lenient_normalize(kind, document)
            canonical = canonical_doc(document)
        except (ValueError, TypeError, UnicodeDecodeError, RecursionError) as exc:
            errors.append(f"{name}: {type(exc).__name__}: {exc}")
            continue
        out.append(ArtifactInterpretation(name, document, canonical, dup))
    return out


# ---------------------------------------------------------------------------
# Other artefact families
# ---------------------------------------------------------------------------
def _toml_interpretations(kind: str, raw: bytes, errors: list[str]):
    import tomllib

    out: list[ArtifactInterpretation] = []
    try:
        text = raw.decode("utf-8-sig")
        document = tomllib.loads(text)
        out.append(ArtifactInterpretation("toml", document, canonical_doc(document)))
    except (ValueError, UnicodeDecodeError) as exc:
        errors.append(f"toml: {type(exc).__name__}: {exc}")
    if out:
        try:
            document2 = lenient_normalize(kind, _normalise_strings(out[0].document))
            out.append(ArtifactInterpretation("toml_lenient", document2, canonical_doc(document2)))
        except Exception as exc:  # pragma: no cover - defensive
            errors.append(f"toml_lenient: {type(exc).__name__}: {exc}")
    return out


_FENCED_JSON = re.compile(r"```(?:json|jsonc|json5)?\s*\n(.*?)```", re.DOTALL)


def _markdown_interpretations(kind: str, raw: bytes, dialects: Iterable[Mapping[str, Any]], errors: list[str]):
    out: list[ArtifactInterpretation] = []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        errors.append(f"markdown: UnicodeDecodeError: {exc}")
        return out
    try:
        front, body = _yaml.load_front_matter(text)
    except _yaml.YamlLiteError as exc:
        errors.append(f"frontmatter: YamlLiteError: {exc}")
        front, body = None, text
    if front is not None:
        out.append(ArtifactInterpretation("yaml_frontmatter", front, canonical_doc(front)))
        lenient_front = lenient_normalize(kind, _normalise_strings(front))
        out.append(ArtifactInterpretation("yaml_frontmatter_lenient", lenient_front, canonical_doc(lenient_front)))
    if kind == "agents_md":
        for block in _FENCED_JSON.findall(body):
            out.extend(
                _json_interpretations(kind, block.encode("utf-8"), dialects, errors)
            )
        if not out:
            out.append(ArtifactInterpretation("markdown_plain", {}, "{}"))
    elif not out:
        out.append(ArtifactInterpretation("markdown_plain", {}, "{}"))
    return out


def _gitconfig_interpretations(kind: str, raw: bytes, errors: list[str]):
    out: list[ArtifactInterpretation] = []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        errors.append(f"gitconfig: UnicodeDecodeError: {exc}")
        return out
    for name, first_wins in (("gitconfig_last", False), ("gitconfig_first", True)):
        try:
            document = _gitconfig.parse(text, first_wins=first_wins)
            out.append(ArtifactInterpretation(name, document, canonical_doc(document)))
        except _gitconfig.GitConfigError as exc:
            errors.append(f"{name}: {exc}")
    return out


def _gitattributes_interpretations(kind: str, raw: bytes, errors: list[str]):
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        errors.append(f"gitattributes: UnicodeDecodeError: {exc}")
        return []
    filters: list[str] = []
    diffs: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        for attr in parts[1:]:
            if attr.startswith("filter="):
                filters.append(attr.split("=", 1)[1])
            elif attr.startswith("diff="):
                diffs.append(attr.split("=", 1)[1])
    document = {"filters": sorted(set(filters)), "diffs": sorted(set(diffs))}
    return [ArtifactInterpretation("gitattributes", document, canonical_doc(document))]


def _yaml_interpretations(kind: str, raw: bytes, errors: list[str]):
    out: list[ArtifactInterpretation] = []
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        errors.append(f"yaml: UnicodeDecodeError: {exc}")
        return out
    try:
        document = _yaml.loads(text)
        if not isinstance(document, dict):
            raise _yaml.YamlLiteError("top-level YAML is not a mapping")
        out.append(ArtifactInterpretation("yaml_lite", document, canonical_doc(document)))
    except _yaml.YamlLiteError as exc:
        errors.append(f"yaml_lite: {exc}")
    return out


def _json_dialects() -> tuple[Mapping[str, Any], ...]:
    dialects = _param("dialects")
    if isinstance(dialects, list) and dialects:
        return tuple(dialects)
    return (
        {"name": "json_strict_last", "encoding": "utf8", "jsonc": False, "json5": False, "dup": "last"},
        {"name": "json_strict_first", "encoding": "utf8", "jsonc": False, "json5": False, "dup": "first"},
        {"name": "jsonc_last", "encoding": "utf8", "jsonc": True, "json5": False, "dup": "last"},
        {"name": "jsonc_first", "encoding": "utf8", "jsonc": True, "json5": False, "dup": "first"},
    )


def must_parse_artifact(kind: str, raw: bytes, dialects: Iterable[Mapping[str, Any]] | None = None) -> ArtifactParseResult:
    """Must-parse ``raw`` as artefact ``kind`` over every parser dialect.

    ``dialects`` overrides the JSON dialect set (used by the B4-a1 ablation, which checks a
    single parser only).
    """
    raw_sha = hashlib.sha256(raw).hexdigest()
    errors: list[str] = []
    json_kinds = set(_param("json_artifact_types") or _JSON_KINDS_DEFAULT)
    dialect_set = tuple(dialects) if dialects is not None else _json_dialects()

    if kind in json_kinds:
        interps = _json_interpretations(kind, raw, dialect_set, errors)
    elif kind == "codex_config":
        interps = _toml_interpretations(kind, raw, errors)
    elif kind in ("skill_md", "agent_md", "agents_md", "command_md", "context_md"):
        interps = _markdown_interpretations(kind, raw, dialect_set, errors)
    elif kind == "git_config":
        interps = _gitconfig_interpretations(kind, raw, errors)
    elif kind == "gitattributes":
        interps = _gitattributes_interpretations(kind, raw, errors)
    elif kind == "ci_workflow":
        interps = _yaml_interpretations(kind, raw, errors)
    else:
        errors.append(f"unknown artefact kind {kind!r}")
        interps = []

    distinct: list[ArtifactInterpretation] = []
    seen: set[str] = set()
    for interp in interps:
        if interp.canonical in seen:
            continue
        seen.add(interp.canonical)
        distinct.append(interp)

    return ArtifactParseResult(
        kind=kind,
        ok=bool(distinct),
        raw_sha256=raw_sha,
        interpretations=tuple(interps),
        distinct_documents=tuple(interp.document for interp in distinct),
        ambiguous=len(distinct) > 1,
        errors=tuple(errors),
    )
