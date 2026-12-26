"""Closed-world bundle enumeration (R9) — Phase 1.

``enumerate_bundle(root)`` enumerates **everything** a repository bundle can carry that a
harness loader could read as configuration:

* regular files (including hidden files and dot-directories: ``.claude/``, ``.vscode/`` …);
* symbolic links (recorded as ``kind="symlink"`` — never followed; flagged as a structural
  issue under R8);
* archived files (``.zip`` / ``.tar[.gz|.bz2|.xz]``), expanded recursively (nested archives up
  to ``archive_depth``) with members whose paths escape the archive root flagged;
* hard links (``st_nlink > 1`` flagged, R8);
* path case collisions (two bundle paths that collide on a case-insensitive file system);
* nested repositories: every ``.git/`` directory below the root is visited like any other
  directory, so nested ``.git/config`` files are enumerated too.

Each entry is classified against the artifact registry of
``docs/spec_snapshot/phase1_model_parameters.json`` (case-insensitively, so that a case
collision on ``.CLAUDE/settings.json`` is still recognised as an artifact).

The bundle digest is the SHA-256 of the canonical ``(path, content-hash-or-link-target)``
list, independent of traversal order.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import tarfile
import zipfile
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

from .params import get as _param

__all__ = [
    "PHASE",
    "BundleEntry",
    "BundleEnumeration",
    "classify_artifact",
    "enumerate_bundle",
    "bundle_enumeration_digest",
    "path_matches",
]

PHASE = "Phase 1"

_MAX_MEMBER_BYTES = 2 * 1024 * 1024  # refuse to expand archive members larger than 2 MiB
_DEFAULT_PATTERNS: list[dict[str, Any]] = [
    {"type": "vscode_tasks", "patterns": ["**/.vscode/tasks.json"], "precedence": 3},
    {"type": "vscode_settings", "patterns": ["**/.vscode/settings.json"], "precedence": 3},
    {"type": "vscode_mcp", "patterns": ["**/.vscode/mcp.json"], "precedence": 3},
    {"type": "claude_settings", "patterns": ["**/.claude/settings.json"], "precedence": 3},
    {"type": "claude_settings_local", "patterns": ["**/.claude/settings.local.json"], "precedence": 2},
    {"type": "mcp_json", "patterns": ["**/.mcp.json", "**/.cursor/mcp.json", "**/claude_desktop_config.json"], "precedence": 3},
    {"type": "codex_config", "patterns": ["**/.codex/config.toml"], "precedence": 3},
    {"type": "gemini_settings", "patterns": ["**/.gemini/settings.json"], "precedence": 3},
    {"type": "skill_md", "patterns": ["**/.claude/skills/**/SKILL.md"], "precedence": 3},
    {"type": "agent_md", "patterns": ["**/.claude/agents/**/*.md"], "precedence": 3},
    {"type": "agents_md", "patterns": ["**/AGENTS.md", "**/CLAUDE.md", "**/GEMINI.md"], "precedence": 3},
    {"type": "git_config", "patterns": ["**/.git/config"], "precedence": 3},
    {"type": "gitattributes", "patterns": ["**/.gitattributes"], "precedence": 3},
    {"type": "devcontainer", "patterns": ["**/.devcontainer/devcontainer.json", "**/devcontainer.json"], "precedence": 3},
    {"type": "ci_workflow", "patterns": ["**/.github/workflows/*.yml", "**/.github/workflows/*.yaml"], "precedence": 3},
]


def _registry() -> list[dict[str, Any]]:
    table = _param("artifact_patterns")
    if isinstance(table, list) and table:
        return table
    return _DEFAULT_PATTERNS


def _segment_regex(segment: str) -> str:
    out: list[str] = []
    for ch in segment:
        if ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
    return "".join(out)


@lru_cache(maxsize=256)
def _pattern_regex(pattern: str) -> re.Pattern[str]:
    segments = pattern.split("/")
    parts: list[str] = []
    for idx, segment in enumerate(segments):
        last = idx == len(segments) - 1
        if segment == "**":
            parts.append(".*" if last else "(?:[^/]+/)*")
            continue
        parts.append(_segment_regex(segment))
        if not last:
            parts.append("/")
    return re.compile("^" + "".join(parts) + "$", re.IGNORECASE)


def path_matches(pattern: str, path: str) -> bool:
    return bool(_pattern_regex(pattern).match(path))


def classify_artifact(path: str) -> tuple[str, str] | None:
    """Return ``(artifact_type, source_role)`` for a bundle-relative posix path, else None."""
    for entry in _registry():
        for pattern in entry.get("patterns", []):
            if path_matches(pattern, path):
                role = "project_local" if entry["type"] == "claude_settings_local" else "project"
                return str(entry["type"]), role
    return None


@dataclass(frozen=True)
class BundleEntry:
    path: str
    kind: str                          # file | symlink | archive_member
    size: int = 0
    sha256: str | None = None
    link_target: str | None = None
    artifact_type: str | None = None
    source_role: str = "project"
    flags: tuple[str, ...] = ()
    depth: int = 0
    container: str | None = None
    data: bytes | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class BundleEnumeration:
    root: str
    entries: tuple[BundleEntry, ...]
    issues: tuple[str, ...]
    digest: str
    file_count: int = 0
    artifact_count: int = 0

    def artifacts(self) -> tuple[BundleEntry, ...]:
        return tuple(e for e in self.entries if e.artifact_type is not None)

    def files(self) -> dict[str, bytes]:
        return {e.path: e.data for e in self.entries if e.data is not None and e.kind != "symlink"}

    def has_structural_issues(self) -> bool:
        return bool(self.issues)


def bundle_enumeration_digest(entries: tuple[BundleEntry, ...] | list[BundleEntry]) -> str:
    payload: list[list[str | None]] = []
    for entry in entries:
        if entry.kind == "symlink":
            payload.append([entry.path, f"symlink:{entry.link_target}"])
        else:
            payload.append([entry.path, entry.sha256])
    payload.sort(key=lambda item: (item[0] or ""))
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".whl", ".jar")


def _is_archive(path: str) -> bool:
    lowered = path.lower()
    return any(lowered.endswith(suffix) for suffix in _ARCHIVE_SUFFIXES)


def _normalise_member_path(name: str) -> tuple[str, bool]:
    """Return (normalised posix path, escape_flag)."""
    raw = name.replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        return raw.lstrip("/"), True
    normalised = str(PurePosixPath(raw))
    while normalised.startswith("./"):
        normalised = normalised[2:]
    escaped = normalised == ".." or normalised.startswith("../") or "/../" in normalised
    if escaped:
        normalised = normalised.replace("../", "").lstrip("/") or "escaped"
    return normalised, escaped


def _expand_archive(
    container: str,
    data: bytes,
    depth: int,
    max_depth: int,
    entries: list[BundleEntry],
    issues: list[str],
    check_structure: bool,
) -> None:
    lowered = container.lower()
    members: list[tuple[str, bytes | None, str | None, bool]] = []  # (name, bytes, symlink_target, is_dir)
    try:
        if lowered.endswith(".zip") or lowered.endswith(".whl") or lowered.endswith(".jar"):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if info.file_size > _MAX_MEMBER_BYTES:
                        members.append((info.filename, b"", None, False))
                        continue
                    try:
                        blob = zf.read(info)
                    except Exception:  # pragma: no cover - corrupt member
                        blob = b""
                    members.append((info.filename, blob, None, False))
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for member in tf.getmembers():
                    if member.issym() or member.islnk():
                        members.append((member.name, None, member.linkname, False))
                        continue
                    if not member.isfile():
                        continue
                    if member.size > _MAX_MEMBER_BYTES:
                        members.append((member.name, b"", None, False))
                        continue
                    extracted = tf.extractfile(member)
                    blob = extracted.read() if extracted is not None else b""
                    members.append((member.name, blob, None, False))
    except (zipfile.BadZipFile, tarfile.TarError, OSError, ValueError) as exc:
        if check_structure:
            issues.append(f"archive_error:{container}:{type(exc).__name__}")
        return

    for name, blob, link_target, _is_dir in members:
        normalised, escaped = _normalise_member_path(name)
        member_path = f"{container}!/{normalised}"
        flags: list[str] = []
        if escaped:
            flags.append("path_escape")
            if check_structure:
                issues.append(f"path_escape:{member_path}")
        if link_target is not None:
            flags.append("symlink")
            if check_structure:
                issues.append(f"symlink:{member_path}->{link_target}")
            entries.append(
                BundleEntry(
                    path=member_path,
                    kind="symlink",
                    link_target=link_target,
                    artifact_type=(classify_artifact(normalised) or (None,))[0],
                    flags=tuple(flags),
                    depth=depth,
                    container=container,
                )
            )
            continue
        data_blob = blob if blob is not None else b""
        sha = hashlib.sha256(data_blob).hexdigest()
        art = classify_artifact(normalised)
        entries.append(
            BundleEntry(
                path=member_path,
                kind="archive_member",
                size=len(data_blob),
                sha256=sha,
                artifact_type=art[0] if art else None,
                source_role=art[1] if art else "project",
                flags=tuple(flags),
                depth=depth,
                container=container,
                data=data_blob,
            )
        )
        if _is_archive(normalised) and depth < max_depth and data_blob:
            _expand_archive(member_path, data_blob, depth + 1, max_depth, entries, issues, check_structure)


def enumerate_bundle(
    root: str | os.PathLike[str],
    *,
    check_structure: bool = True,
    archive_depth: int = 3,
) -> BundleEnumeration:
    """Closed-world enumeration of a repository bundle rooted at ``root``."""
    root_path = Path(root)
    entries: list[BundleEntry] = []
    issues: list[str] = []

    def walk(directory: Path, prefix: str) -> None:
        try:
            children = sorted(os.scandir(directory), key=lambda d: d.name)
        except OSError as exc:
            if check_structure:
                issues.append(f"unreadable:{prefix or '.'}:{type(exc).__name__}")
            return
        for child in children:
            rel = f"{prefix}/{child.name}" if prefix else child.name
            try:
                st = child.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                try:
                    target = os.readlink(child.path)
                except OSError:  # pragma: no cover
                    target = ""
                art = classify_artifact(rel)
                entries.append(
                    BundleEntry(
                        path=rel,
                        kind="symlink",
                        link_target=target,
                        artifact_type=art[0] if art else None,
                        source_role=art[1] if art else "project",
                        flags=("symlink",),
                    )
                )
                if check_structure:
                    issues.append(f"symlink:{rel}->{target}")
                continue
            if stat.S_ISDIR(st.st_mode):
                walk(Path(child.path), rel)
                continue
            if not stat.S_ISREG(st.st_mode):
                if check_structure:
                    issues.append(f"special_file:{rel}")
                continue
            try:
                with open(child.path, "rb") as handle:
                    data = handle.read()
            except OSError:
                if check_structure:
                    issues.append(f"unreadable:{rel}")
                continue
            sha = hashlib.sha256(data).hexdigest()
            flags: list[str] = []
            if st.st_nlink > 1:
                flags.append("hardlink")
                if check_structure:
                    issues.append(f"hardlink:{rel}")
            art = classify_artifact(rel)
            entries.append(
                BundleEntry(
                    path=rel,
                    kind="file",
                    size=len(data),
                    sha256=sha,
                    artifact_type=art[0] if art else None,
                    source_role=art[1] if art else "project",
                    flags=tuple(flags),
                    data=data,
                )
            )
            if _is_archive(rel):
                _expand_archive(rel, data, 1, archive_depth, entries, issues, check_structure)

    walk(root_path, "")

    # case collisions over every path (files, archives, archive members)
    folded: dict[str, list[str]] = {}
    for entry in entries:
        folded.setdefault(entry.path.casefold(), []).append(entry.path)
    colliding: set[str] = set()
    for paths in folded.values():
        distinct = sorted(set(paths))
        if len(distinct) > 1:
            colliding.update(distinct)
            if check_structure:
                issues.append("case_collision:" + "|".join(distinct))
    if colliding:
        entries = [
            BundleEntry(
                path=e.path, kind=e.kind, size=e.size, sha256=e.sha256, link_target=e.link_target,
                artifact_type=e.artifact_type, source_role=e.source_role,
                flags=tuple(sorted(set(e.flags) | ({"case_collision"} if e.path in colliding else set()))),
                depth=e.depth, container=e.container, data=e.data,
            )
            for e in entries
        ]

    entries.sort(key=lambda e: (e.path, e.kind))
    digest = bundle_enumeration_digest(entries)
    file_count = sum(1 for e in entries if e.kind != "symlink")
    artifact_count = sum(1 for e in entries if e.artifact_type is not None)
    return BundleEnumeration(
        root=str(root_path),
        entries=tuple(entries),
        issues=tuple(sorted(set(issues))),
        digest=digest,
        file_count=file_count,
        artifact_count=artifact_count,
    )
