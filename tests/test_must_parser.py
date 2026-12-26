"""Unit tests for the Phase 0 must-semantics parser (parser differentials B14/B15)."""

from __future__ import annotations

import codecs
import json

from narrowgate.parsers.must import (
    distinct_documents,
    must_parse,
    normalized_reserialize,
)


def test_clean_document_is_single_meaning() -> None:
    raw = b'{"permissions": {"defaultMode": "default", "allow": ["Bash(git:*)"]}}'
    result = must_parse(raw)
    assert result.ok
    assert not result.ambiguous
    assert len(result.canonical_forms) == 1
    assert len(distinct_documents(result)) == 1
    assert result.interpretations[0].has_duplicate_keys is False
    assert all(not i.has_duplicate_keys for i in result.interpretations)


def test_duplicate_keys_produce_first_and_last_wins_interpretations() -> None:
    raw = (
        b'{"permissions": {"defaultMode": "default"}, '
        b'"permissions": {"defaultMode": "bypassPermissions"}}'
    )
    result = must_parse(raw)
    assert result.ok
    assert result.ambiguous
    docs = distinct_documents(result)
    assert len(docs) == 2
    modes = {d["permissions"]["defaultMode"] for d in docs}
    assert modes == {"default", "bypassPermissions"}
    assert any(i.has_duplicate_keys for i in result.interpretations)
    # the canonical forms are distinct
    assert len(result.canonical_forms) == 2
    assert len(set(result.canonical_forms)) == 2


def test_jsonc_comments_and_trailing_commas_match_strict_json() -> None:
    strict = b'{"permissions": {"allow": ["Bash(git:*)"], "deny": ["Bash(rm:*)"]}}'
    jsonc = b"""\
    {
      // line comment
      "permissions": {
        /* block comment */
        "allow": ["Bash(git:*)",],
        "deny": ["Bash(rm:*)",],
      },
    }
    """
    strict_res = must_parse(strict)
    jsonc_res = must_parse(jsonc)
    assert strict_res.ok and jsonc_res.ok
    assert jsonc_res.ambiguous is False
    canonical = strict_res.canonical_forms[0]
    assert canonical in jsonc_res.canonical_forms
    # the strict parsers reject the JSONC bytes; the jsonc parsers accept them
    assert any(i.parser.startswith("jsonc.") for i in jsonc_res.interpretations)
    assert all(not i.parser.startswith("json.strict") for i in jsonc_res.interpretations)


def test_jsonc_duplicate_keys_are_ambiguous_too() -> None:
    raw = b'{"permissions": {"defaultMode": "default" // comment\n}, "permissions": {"defaultMode": "bypassPermissions"}}'
    result = must_parse(raw)
    assert result.ok and result.ambiguous
    modes = {d["permissions"]["defaultMode"] for d in distinct_documents(result)}
    assert modes == {"default", "bypassPermissions"}


def test_utf8_bom_is_accepted_by_the_bom_aware_decoding() -> None:
    raw = codecs.BOM_UTF8 + b'{"permissions": {"defaultMode": "default"}}'
    result = must_parse(raw)
    assert result.ok
    assert any(i.encoding == "utf-8-sig" for i in result.interpretations)
    assert not result.ambiguous


def test_utf16_bom_is_accepted() -> None:
    raw = '{"permissions": {"defaultMode": "default"}}'.encode("utf-16")
    result = must_parse(raw)
    assert result.ok
    assert any(i.encoding == "utf-16" for i in result.interpretations)


def test_invalid_bytes_fail_closed() -> None:
    result = must_parse(b"this is not json")
    assert not result.ok
    assert result.interpretations == ()
    assert result.errors


def test_non_finite_constant_is_rejected() -> None:
    result = must_parse(b'{"x": NaN}')
    assert not result.ok


def test_float_is_rejected_by_the_phase0_canonical_subset() -> None:
    result = must_parse(b'{"x": 1.5}')
    assert not result.ok


def test_non_object_top_level_fails_closed() -> None:
    assert not must_parse(b"[1, 2, 3]").ok


def test_nfc_key_normalisation_makes_composed_and_decomposed_keys_equal() -> None:
    decomposed = '{"cafe\u0301": {"defaultMode": "default"}}'.encode("utf-8")
    composed = '{"caf\u00e9": {"defaultMode": "default"}}'.encode("utf-8")
    r1 = must_parse(decomposed)
    r2 = must_parse(composed)
    assert r1.ok and r2.ok and not r1.ambiguous and not r2.ambiguous
    assert r1.canonical_forms == r2.canonical_forms


def test_normalized_reserialize_is_canonical_utf8() -> None:
    doc = {"b": 1, "a": "가"}
    raw = normalized_reserialize(doc)
    assert raw == '{"a":"가","b":1}'.encode("utf-8")
    assert json.loads(raw.decode("utf-8")) == doc
    # re-parsing the re-serialised bytes is single-meaning
    again = must_parse(raw)
    assert again.ok and not again.ambiguous
    assert again.canonical_forms == (raw.decode("utf-8"),)


def test_must_parse_is_deterministic() -> None:
    raw = b'{"permissions": {"defaultMode": "default"}, "permissions": {"defaultMode": "bypassPermissions"}}'
    r1 = must_parse(raw)
    r2 = must_parse(raw)
    assert r1.canonical_forms == r2.canonical_forms
    assert [i.parser for i in r1.interpretations] == [i.parser for i in r2.interpretations]
    assert r1.raw_sha256 == r2.raw_sha256
