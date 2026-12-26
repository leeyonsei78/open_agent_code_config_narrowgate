"""Document and metadata guards for the repository.

The forbidden affiliation tokens are stored *reversed* so that this guard file itself
contains none of the literal forbidden strings; the repository-wide scan therefore
covers every tracked text file including this test.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO_URL = "https://github.com/leeyonsei78/open_agent_code_config_narrowgate"
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".hypothesis", ".venv", "venv", "build", "dist"}


def _rev(text: str) -> str:
    return text[::-1]


# stored reversed so that no literal forbidden token appears in this file (six
# affiliation tokens: university, company and short forms)
ENCODED_TOKENS: tuple[str, ...] = ("iesnoY", "세연", "대세연", "aniL", "ANIL", "아니라")
FORBIDDEN_TOKENS: tuple[str, ...] = tuple(_rev(item) for item in ENCODED_TOKENS)


def _iter_repo_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(ROOT).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        yield path


def test_repository_has_zero_forbidden_affiliation_tokens() -> None:
    assert tuple(_rev(token) for token in FORBIDDEN_TOKENS) == ENCODED_TOKENS
    assert len(FORBIDDEN_TOKENS) == 6
    hits: list[tuple[str, str]] = []
    for path in _iter_repo_files():
        relative = str(path.relative_to(ROOT))
        for token in FORBIDDEN_TOKENS:
            if token in relative:
                hits.append((relative, f"path contains {token!r}"))
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for token in FORBIDDEN_TOKENS:
            if token in text:
                hits.append((relative, token))
    assert hits == [], f"forbidden affiliation tokens found: {hits[:10]}"


def test_author_metadata_is_independent_researcher() -> None:
    required_tokens = ("Jongjae Lee", "Independent Researcher", "0009-0001-2693-1482")
    for rel in (
        "README.md",
        "docs/PREREGISTRATION.md",
        "docs/FORMAL_MODEL.md",
        "docs/THREAT_MODEL.md",
        "repro_manifest.json",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        for token in required_tokens:
            assert token in text, f"missing {token!r} in {rel}"
    cff = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    assert "given-names: Jongjae" in cff and "family-names: Lee" in cff
    for token in ("Independent Researcher", "0009-0001-2693-1482"):
        assert token in cff, f"missing {token!r} in CITATION.cff"


def test_repository_url_is_the_confirmed_name() -> None:
    assert REPO_URL in (ROOT / "README.md").read_text(encoding="utf-8")
    assert REPO_URL in (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    manifest = json.loads((ROOT / "repro_manifest.json").read_text(encoding="utf-8"))
    assert manifest["repository"] == "leeyonsei78/open_agent_code_config_narrowgate"
    assert manifest["repository_url"] == REPO_URL


def test_preregistration_sha256_is_recorded_and_matches() -> None:
    prereg = ROOT / "docs" / "PREREGISTRATION.md"
    actual = hashlib.sha256(prereg.read_bytes()).hexdigest()
    sha_line = (ROOT / "docs" / "PREREGISTRATION.sha256").read_text(encoding="utf-8").strip()
    parts = sha_line.split()
    assert parts[0] == actual
    assert parts[1].endswith("docs/PREREGISTRATION.md")
    manifest = json.loads((ROOT / "repro_manifest.json").read_text(encoding="utf-8"))
    assert manifest["preregistration"]["sha256"] == actual
    assert manifest["preregistration"]["path"] == "docs/PREREGISTRATION.md"


def test_preregistration_freezes_required_design_tokens() -> None:
    text = (ROOT / "docs" / "PREREGISTRATION.md").read_text(encoding="utf-8")
    for token in (
        "H1", "H2", "H3", "H4", "H5",
        "2000–2031", "1900–1907",
        "300", "160", "40", "60",
        "ESBR", "FPR", "mutation closure",
        "100,000", "10,000",
        "Wilson", "B0", "B1", "B2", "B3", "B4",
        "B4-a1", "B4-a2", "B4-a3", "B4-a4",
        "Track 2", "2026-12-26",
        "Jongjae Lee", "Independent Researcher", "0009-0001-2693-1482",
    ):
        assert token in text, f"missing token {token!r} in PREREGISTRATION.md"


def test_required_documents_and_snapshots_exist() -> None:
    required = (
        "README.md",
        "LICENSE",
        "LICENSE-DATA",
        "CITATION.cff",
        "pyproject.toml",
        "repro_manifest.json",
        "docs/PREREGISTRATION.md",
        "docs/PREREGISTRATION.sha256",
        "docs/THREAT_MODEL.md",
        "docs/FORMAL_MODEL.md",
        "docs/DEVIATIONS.md",
        "docs/spec_snapshot/README.md",
        "docs/spec_snapshot/owasp_ai_agent_security_cheat_sheet.md",
        "docs/spec_snapshot/claude_code_settings_precedence.md",
        "docs/spec_snapshot/cve_2025_53773_vscode_copilot.md",
        "docs/spec_snapshot/cve_2026_33068_claude_code.md",
        "docs/spec_snapshot/related_advisories_and_patches.md",
        "docs/spec_snapshot/kr_financial_network_separation.md",
        "results/phase0/phase0_checks.json",
    )
    for rel in required:
        assert (ROOT / rel).is_file(), f"missing required file {rel}"


def test_formal_model_contains_the_five_theorems() -> None:
    text = (ROOT / "docs" / "FORMAL_MODEL.md").read_text(encoding="utf-8")
    for token in ("Theorem 1", "Theorem 2", "Theorem 3", "Theorem 4", "Theorem 5", "Definition 4.3"):
        assert token in text, f"missing {token!r} in FORMAL_MODEL.md"


def test_repro_manifest_is_phase1_state() -> None:
    manifest = json.loads((ROOT / "repro_manifest.json").read_text(encoding="utf-8"))
    assert manifest["phase"].startswith("Phase 1")
    assert manifest["experiments"]["main_experiments_run"] is True
    assert manifest["author"]["affiliation"] == "Independent Researcher"
    assert manifest["author"]["orcid"] == "0009-0001-2693-1482"
    assert manifest["experiments"]["seeds"] == list(range(2000, 2032))
    assert "results/summary.csv" in [r["path"] for r in manifest["experiments"]["results"]]


def test_readme_contains_repro_commands_and_results() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    for token in ("pytest", "scripts/run_phase0_checks.py", "Hypothesis", "10,000", "sha256", REPO_URL):
        assert token in text, f"missing {token!r} in README.md"
