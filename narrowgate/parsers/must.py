"""Must-semantics parser for repository-controlled configuration bytes (Phase 0 minimal).

Definition (docs/FORMAL_MODEL.md § 6, Theorem 3)
------------------------------------------------
For a byte string ``c`` and the set ``Parsers`` of parsers an ecosystem may use::

    A_must(p, c) = ⨆_{π ∈ Parsers} eff_π(p, c)

The gate may accept ``c`` only when ``A_must(p, c) ⊑ p``.  This module produces
the *interpretations* ``J_π(c)`` (one per parser family), flags ambiguity when
distinct canonical forms result, and offers :func:`normalized_reserialize` for
the canonical re-serialisation remedy (NFC, sorted keys, no comments, no
duplicate keys).

Phase 0 parser set (the differentials behind bypass class B14/B15)
------------------------------------------------------------------
* strict JSON — duplicate keys **last-wins** (Python ``json.loads`` default)
* strict JSON — duplicate keys **first-wins**
* JSONC (``//`` and ``/* */`` comments, trailing commas) — last-wins / first-wins
* UTF-8 (plain), UTF-8 with BOM (``utf-8-sig``), UTF-16 with BOM (``utf-16``)
* key normalisation to Unicode NFC

JSON5 (single quotes, unquoted keys), UTF-16 without BOM, TOML, YAML front
matter and git config are Phase 1.

Fail-closed rules (documented Phase 0 limits)
---------------------------------------------
* bytes accepted by **no** parser → ``MustParseResult(ok=False)``;
* ``NaN`` / ``Infinity`` constants are rejected by every parser;
* a document whose canonical form cannot be produced (e.g. it contains a
  floating-point number, unsupported by the Phase 0 JCS subset) counts as a
  parse failure of that variant; if every variant fails, ``ok=False``.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from ..lattice import canonical_json

__all__ = [
    "PARSER_NAMES",
    "Interpretation",
    "MustParseResult",
    "must_parse",
    "distinct_documents",
    "normalized_reserialize",
]


@dataclass(frozen=True)
class Interpretation:
    """One parser's reading ``J_π(c)`` of the raw bytes."""

    parser: str
    encoding: str
    document: dict[str, Any]
    canonical: str
    has_duplicate_keys: bool


@dataclass(frozen=True)
class MustParseResult:
    """Result of must-parsing one configuration artefact."""

    ok: bool
    raw_sha256: str
    interpretations: tuple[Interpretation, ...] = ()
    canonical_forms: tuple[str, ...] = ()
    ambiguous: bool = False
    errors: tuple[str, ...] = ()

    def distinct(self) -> tuple[Interpretation, ...]:
        """One interpretation per distinct canonical form (deterministic order)."""
        seen: set[str] = set()
        out: list[Interpretation] = []
        for interp in self.interpretations:
            if interp.canonical in seen:
                continue
            seen.add(interp.canonical)
            out.append(interp)
        return tuple(out)


# ---------------------------------------------------------------------------
# JSONC helpers (comments + trailing commas), string-aware
# ---------------------------------------------------------------------------
def _strip_comments(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    quote = '"'
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            # JSON5-style single quotes are not parsed here; tracking them avoids
            # mis-reading a // inside a single-quoted string as a comment.
            in_str = True
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            if j == -1:
                break
            i = j  # keep the newline itself
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            if j == -1:
                raise ValueError("unterminated block comment")
            i = j + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_trailing_commas(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    quote = '"'
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                in_str = False
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = True
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1  # drop the trailing comma
                continue
        out.append(ch)
        i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# Parser variants
# ---------------------------------------------------------------------------
# (parser name, strip JSONC?, first-wins duplicate keys?)
_PARSER_TABLE: tuple[tuple[str, bool, bool], ...] = (
    ("json.strict.last_wins", False, False),
    ("json.strict.first_wins", False, True),
    ("jsonc.last_wins", True, False),
    ("jsonc.first_wins", True, True),
)
PARSER_NAMES: tuple[str, ...] = tuple(name for name, _, _ in _PARSER_TABLE)


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token!r} is rejected")


def _make_pairs_hook(first_wins: bool, duplicate_flag: list[bool]):
    def hook(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                duplicate_flag[0] = True
                if first_wins:
                    continue
            out[key] = value
        return out

    return hook


def _nfc_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            unicodedata.normalize("NFC", key) if isinstance(key, str) else key: _nfc_keys(val)
            for key, val in value.items()
        }
    if isinstance(value, list):
        return [_nfc_keys(item) for item in value]
    return value


def _parse_json_text(text: str, *, first_wins: bool, strip_jsonc: bool) -> tuple[dict[str, Any], bool]:
    source = text
    if strip_jsonc:
        source = _strip_trailing_commas(_strip_comments(source))
    duplicate_flag = [False]
    document = json.loads(
        source,
        object_pairs_hook=_make_pairs_hook(first_wins, duplicate_flag),
        parse_constant=_reject_constant,
    )
    if not isinstance(document, dict):
        raise ValueError("top-level JSON value is not an object")
    return _nfc_keys(document), duplicate_flag[0]


def _decode_candidates(raw: bytes) -> list[tuple[str, str]]:
    """Decodings a parser family may apply, in deterministic order."""
    candidates: list[tuple[str, str]] = []
    seen_texts: set[str] = set()

    def add(name: str, text: str) -> None:
        if text in seen_texts:
            return
        seen_texts.add(text)
        candidates.append((name, text))

    if raw.startswith(codecs.BOM_UTF16_LE) or raw.startswith(codecs.BOM_UTF16_BE):
        try:
            add("utf-16", raw.decode("utf-16"))
        except UnicodeDecodeError:
            pass
    if raw.startswith(codecs.BOM_UTF8):
        try:
            add("utf-8-sig", raw.decode("utf-8-sig"))
        except UnicodeDecodeError:
            pass
    try:
        add("utf-8", raw.decode("utf-8"))  # BOM (if any) stays as U+FEFF -> json fails
    except UnicodeDecodeError:
        pass
    return candidates


def must_parse(raw: bytes) -> MustParseResult:
    """Parse ``raw`` under every Phase 0 parser variant (must-semantics input)."""
    raw_sha = hashlib.sha256(raw).hexdigest()
    interpretations: list[Interpretation] = []
    errors: list[str] = []

    for encoding_name, text in _decode_candidates(raw):
        for parser_name, strip_jsonc, first_wins in _PARSER_TABLE:
            try:
                document, duplicate = _parse_json_text(
                    text, first_wins=first_wins, strip_jsonc=strip_jsonc
                )
                canonical = canonical_json(document)
            except (ValueError, TypeError, RecursionError) as exc:  # json.JSONDecodeError ⊂ ValueError
                errors.append(f"{parser_name}/{encoding_name}: {type(exc).__name__}: {exc}")
                continue
            interpretations.append(
                Interpretation(
                    parser=parser_name,
                    encoding=encoding_name,
                    document=document,
                    canonical=canonical,
                    has_duplicate_keys=duplicate,
                )
            )

    canonical_forms = tuple(sorted({interp.canonical for interp in interpretations}))
    ok = bool(interpretations)
    return MustParseResult(
        ok=ok,
        raw_sha256=raw_sha,
        interpretations=tuple(interpretations),
        canonical_forms=canonical_forms,
        ambiguous=len(canonical_forms) > 1,
        errors=tuple(errors),
    )


def distinct_documents(result: MustParseResult) -> tuple[dict[str, Any], ...]:
    """The distinct documents of a successful must-parse (empty when ``ok=False``)."""
    if not result.ok:
        return ()
    return tuple(interp.document for interp in result.distinct())


def normalized_reserialize(document: Mapping[str, Any]) -> bytes:
    """Canonical re-serialisation remedy (Theorem 3 (ii)): UTF-8, NFC, sorted keys.

    Duplicate keys cannot survive this step because the input is already a parsed
    document; the result is a single-parser, single-meaning byte string.
    """
    return canonical_json(_nfc_keys(dict(document))).encode("utf-8")
