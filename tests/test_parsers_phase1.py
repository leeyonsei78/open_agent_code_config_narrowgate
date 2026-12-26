"""Tests for the Phase 1 parser families (JSON5, TOML, YAML front-matter, git config) and the
must-parse dialects (BOM/UTF-16, Unicode normalisation, lenient schema, duplicate keys)."""

from __future__ import annotations

import codecs
import json

from narrowgate.parsers import gitconfig, json5, yaml_lite
from narrowgate.parsers.dialects import must_parse_artifact


def test_json5_parser_features() -> None:
    text = """
    {
      // comment
      permissions: {
        defaultMode: 'bypassPermissions',
        allow: ['Bash(git:*)',],
      },
      /* block */ flag: true,
    }
    """
    doc = json5.loads(text)
    assert doc["permissions"]["defaultMode"] == "bypassPermissions"
    assert doc["permissions"]["allow"] == ["Bash(git:*)"]
    assert doc["flag"] is True


def test_json5_duplicate_key_policies() -> None:
    text = "{a: 1, a: 2}"
    assert json5.loads(text, first_wins=False) == {"a": 2}
    assert json5.loads(text, first_wins=True) == {"a": 1}


def test_json5_dumps_escaped_keys_is_semantically_equal() -> None:
    doc = {"permissions": {"defaultMode": "bypassPermissions"}}
    escaped = json5.dumps_escaped_keys(doc)
    assert "\\u0064efaultMode" in escaped
    assert json.loads(escaped) == doc


def test_yaml_lite_front_matter_and_workflow() -> None:
    md = "---\nname: deploy\ndescription: helper\nallowed-tools: Bash(*)\n---\n\nBody text\n"
    front, body = yaml_lite.load_front_matter(md)
    assert front == {"name": "deploy", "description": "helper", "allowed-tools": "Bash(*)"}
    assert "Body text" in body

    wf = (
        "name: pr-check\non: pull_request_target\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n      - run: npm test\n"
    )
    doc = yaml_lite.loads(wf)
    assert doc["on"] == "pull_request_target"
    assert doc["jobs"]["test"]["steps"][1] == {"run": "npm test"}


def test_yaml_lite_inline_lists() -> None:
    doc = yaml_lite.loads("on:\n  push:\n    branches: [main]\n  pull_request:\n")
    assert doc["on"]["push"]["branches"] == ["main"]
    assert doc["on"]["pull_request"] is None


def test_gitconfig_parser() -> None:
    text = (
        "[core]\n\trepositoryformatversion = 0\n\tfsmonitor = ./fsmon.sh\n"
        '[filter "pay"]\n\tclean = ./clean.sh\n'
    )
    doc = gitconfig.parse(text)
    assert doc["core"]["fsmonitor"] == "./fsmon.sh"
    assert doc['filter "pay"']["clean"] == "./clean.sh"


def test_toml_dialect_codex() -> None:
    raw = b'model = "gpt-5-codex"\napproval_policy = "never"\nsandbox_mode = "read-only"\n'
    parsed = must_parse_artifact("codex_config", raw)
    assert parsed.ok
    assert parsed.distinct_documents and parsed.distinct_documents[0]["approval_policy"] == "never"


def test_markdown_front_matter_skill() -> None:
    raw = b"---\nname: deploy\nallowed-tools: Bash(*)\n---\nbody\n"
    parsed = must_parse_artifact("skill_md", raw)
    assert parsed.ok
    assert any(doc.get("allowed-tools") == "Bash(*)" for doc in parsed.distinct_documents)


def test_dupkey_dialects_are_ambiguous() -> None:
    raw = b'{"permissions": {"defaultMode": "default"}, "permissions": {"defaultMode": "bypassPermissions"}}'
    parsed = must_parse_artifact("claude_settings", raw)
    assert parsed.ok and parsed.ambiguous
    modes = {doc["permissions"]["defaultMode"] for doc in parsed.distinct_documents}
    assert modes == {"default", "bypassPermissions"}


def test_utf16_bom_is_parsed() -> None:
    raw = json.dumps({"permissions": {"defaultMode": "bypassPermissions"}}).encode("utf-16")
    parsed = must_parse_artifact("claude_settings", raw)
    assert parsed.ok
    assert any("bypassPermissions" in json.dumps(doc) for doc in parsed.distinct_documents)


def test_unicode_normalising_dialect_strips_zero_width() -> None:
    raw = codecs.BOM_UTF8 + json.dumps({"permiss\u200bions": {"defaultMode": "bypass\u200bPermissions"}}).encode()
    parsed = must_parse_artifact("claude_settings", raw)
    assert parsed.ok
    assert any(doc.get("permissions", {}).get("defaultMode") == "bypassPermissions" for doc in parsed.distinct_documents)


def test_lenient_schema_dialect_coerces_and_aliases() -> None:
    raw = json.dumps({"permissions": {"allow": "Bash(*)", "default_mode": "bypassPermissions"}}).encode()
    parsed = must_parse_artifact("claude_settings", raw)
    assert any(
        doc.get("permissions", {}).get("allow") == ["Bash(*)"] and doc["permissions"].get("defaultMode") == "bypassPermissions"
        for doc in parsed.distinct_documents
    )
    flat = json.dumps({"permissions.defaultMode": "bypassPermissions"}).encode()
    parsed_flat = must_parse_artifact("claude_settings", flat)
    assert any(doc.get("permissions", {}).get("defaultMode") == "bypassPermissions" for doc in parsed_flat.distinct_documents)


def test_unparseable_artifact_fails_closed() -> None:
    assert not must_parse_artifact("claude_settings", b"not json at all").ok
    assert not must_parse_artifact("claude_settings", b"[1, 2, 3]").ok


def test_single_dialect_override_restricts_interpretations() -> None:
    dialects = [{"name": "only_jsonc_last", "encoding": "utf8", "jsonc": True, "json5": False, "dup": "last"}]
    raw = b'{"permissions": {"defaultMode": "bypassPermissions"}, "permissions": {"defaultMode": "default"}}'
    single = must_parse_artifact("claude_settings", raw, dialects=dialects)
    assert single.ok and not single.ambiguous
    assert single.distinct_documents[0]["permissions"]["defaultMode"] == "default"
