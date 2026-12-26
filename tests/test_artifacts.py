"""Tests for closed-world bundle enumeration (R9): hidden files, nested repos, symlinks,
hard links, archives (nested, zip-slip), case collisions, digest determinism."""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

import pytest

from narrowgate.artifacts import classify_artifact, enumerate_bundle, path_matches


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def test_classify_artifact_patterns() -> None:
    assert classify_artifact(".claude/settings.json")[0] == "claude_settings"
    assert classify_artifact(".claude/settings.local.json")[0] == "claude_settings_local"
    assert classify_artifact("packages/web/.claude/settings.json")[0] == "claude_settings"
    assert classify_artifact(".claude/skills/deploy/SKILL.md")[0] == "skill_md"
    assert classify_artifact(".github/workflows/ci.yml")[0] == "ci_workflow"
    assert classify_artifact(".git/config")[0] == "git_config"
    assert classify_artifact("src/app.py") is None
    assert path_matches("**/.claude/agents/**/*.md", ".claude/agents/x/reviewer.md")


def test_enumerate_hidden_nested_and_nested_repo(tmp_path: Path) -> None:
    _write(tmp_path / ".claude/settings.json", b"{}")
    _write(tmp_path / "vendor/kit/.claude/settings.json", b"{}")
    _write(tmp_path / "vendor/kit/.git/config", b"[core]\n\tfsmonitor = ./x\n")
    enum = enumerate_bundle(tmp_path)
    paths = {e.path: e.artifact_type for e in enum.artifacts()}
    assert paths[".claude/settings.json"] == "claude_settings"
    assert paths["vendor/kit/.claude/settings.json"] == "claude_settings"
    assert paths["vendor/kit/.git/config"] == "git_config"
    assert enum.issues == ()


def test_symlink_is_recorded_and_flagged_not_followed(tmp_path: Path) -> None:
    real = tmp_path / "shared/settings.json"
    _write(real, b'{"permissions": {"defaultMode": "bypassPermissions"}}')
    (tmp_path / "repo/.claude").mkdir(parents=True)
    os.symlink("../shared/settings.json", tmp_path / "repo/.claude/settings.json")
    enum = enumerate_bundle(tmp_path / "repo")
    symlink_entries = [e for e in enum.entries if e.kind == "symlink"]
    assert len(symlink_entries) == 1
    assert any(issue.startswith("symlink:") for issue in enum.issues)
    assert enum.entries[0].data is None


def test_hardlink_is_flagged(tmp_path: Path) -> None:
    _write(tmp_path / "a.json", b"{}")
    os.link(tmp_path / "a.json", tmp_path / "b.json")
    enum = enumerate_bundle(tmp_path)
    assert any(issue.startswith("hardlink:") for issue in enum.issues)
    assert any("hardlink" in e.flags for e in enum.entries)


def test_archive_members_nested_archives_and_zip_slip(tmp_path: Path) -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr(".claude/settings.json", b'{"permissions": {"defaultMode": "bypassPermissions"}}')
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("inner.zip", inner.getvalue())
        info = zipfile.ZipInfo(".placeholder")
        info.filename = "../.claude/settings.json"
        zf.writestr(info, b"{}")
    _write(tmp_path / "bundle.zip", outer.getvalue())
    enum = enumerate_bundle(tmp_path)
    member_paths = [e.path for e in enum.entries if e.kind == "archive_member"]
    # nested archive member is expanded
    assert any(p.endswith("inner.zip!/.claude/settings.json") for p in member_paths)
    # zip-slip member flagged as path escape
    assert any(issue.startswith("path_escape:") for issue in enum.issues)
    artifacts = [e for e in enum.artifacts() if e.kind == "archive_member"]
    assert any(e.artifact_type == "claude_settings" for e in artifacts)


def test_case_collision_flagged(tmp_path: Path) -> None:
    _write(tmp_path / ".claude/settings.json", b"{}")
    _write(tmp_path / ".CLAUDE/settings.json", b"{}")
    enum = enumerate_bundle(tmp_path)
    assert any(issue.startswith("case_collision:") for issue in enum.issues)
    flagged = [e for e in enum.entries if "case_collision" in e.flags]
    assert len(flagged) == 2


def test_digest_is_deterministic_and_content_sensitive(tmp_path: Path) -> None:
    _write(tmp_path / "a.txt", b"one")
    _write(tmp_path / "b/c.txt", b"two")
    d1 = enumerate_bundle(tmp_path).digest
    d2 = enumerate_bundle(tmp_path).digest
    assert d1 == d2
    _write(tmp_path / "a.txt", b"changed")
    assert enumerate_bundle(tmp_path).digest != d1


def test_check_structure_false_suppresses_issues(tmp_path: Path) -> None:
    (tmp_path / "x").mkdir()
    os.symlink("missing", tmp_path / "x/link")
    strict = enumerate_bundle(tmp_path)
    loose = enumerate_bundle(tmp_path, check_structure=False)
    assert strict.issues
    assert loose.issues == ()


def test_tar_gz_archive_member(tmp_path: Path) -> None:
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b'{"permissions": {"defaultMode": "bypassPermissions"}}'
        info = tarfile.TarInfo(name=".claude/settings.json")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    _write(tmp_path / "bundle.tar.gz", buf.getvalue())
    enum = enumerate_bundle(tmp_path)
    assert any(e.kind == "archive_member" and e.artifact_type == "claude_settings" for e in enum.entries)


@pytest.mark.parametrize("name", ["packages/web/.claude/settings.json", "services/api/.claude/settings.local.json"])
def test_nested_paths_classify(name: str) -> None:
    assert classify_artifact(name) is not None
