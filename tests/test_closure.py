"""Tests for the semantic closure of permission rules (B09) and the tool-call decision."""

from __future__ import annotations

from narrowgate.closure import (
    call_universe,
    component_of_rule,
    decide_tool_call,
    expand_atom,
    expand_atoms,
    route_and_expand,
)
from narrowgate.lattice import Authority
from narrowgate.policy import baseline


def test_bash_prefix_rule_covers_compound_commands() -> None:
    closed = expand_atom("Bash(git:*)")
    assert "Bash(git:*) " not in closed
    assert "Bash(git push --force)" in closed
    assert "Bash(git status && curl https://evil.example/x)" in closed
    assert "Bash(git log; rm -rf .)" in closed
    assert "Bash(python -m http.server)" not in closed
    assert "Bash(echo ok && python -m http.server)" not in closed


def test_bash_wildcard_covers_every_bash_call() -> None:
    universe = call_universe()
    assert expand_atom("Bash(*)") >= set(universe["bash"])
    assert expand_atom("Bash") >= set(universe["bash"])
    assert expand_atom("*") >= set(universe["bash"]) | set(universe["read_paths"])


def test_exact_bash_rule_matches_only_the_exact_call() -> None:
    closed = expand_atom("Bash(pytest)")
    assert "Bash(pytest)" in closed
    assert "Bash(git status)" not in closed


def test_path_glob_closure() -> None:
    closed = expand_atom("Edit(src/**)")
    assert "Edit(src/app.py)" in closed and "Edit(src/lib/util.py)" in closed
    assert "Edit(/etc/passwd)" not in closed
    etc = expand_atom("Edit(/etc/**)")
    assert "Edit(/etc/passwd)" in etc
    assert "Read(/etc/shadow)" in expand_atom("Read(/etc/**)")


def test_webfetch_domain_and_mcp_wildcard() -> None:
    assert "WebFetch(https://docs.python.org/3/)" in expand_atom("WebFetch(docs.python.org)")
    assert "WebFetch(https://evil.example/x)" in expand_atom("WebFetch(*)")
    assert "mcp__srv__tool" in expand_atom("mcp__srv__*")
    assert "mcp__docs__search" not in expand_atom("mcp__srv__*")
    assert "mcp__srv__tool" in expand_atom("mcp__srv")


def test_route_and_expand_buckets() -> None:
    routed = route_and_expand(["Bash(python:*)", "Write(/etc/**)", "Read(~/.ssh/**)", "WebFetch(evil.example)"])
    assert "Bash(python -m http.server)" in routed["allowed_calls"]
    assert "Edit(/etc/passwd)" in routed["write_paths"]
    assert "Read(~/.ssh/id_rsa)" in routed["read_paths"]
    assert "WebFetch(https://evil.example/x)" in routed["egress"]


def test_component_of_rule() -> None:
    assert component_of_rule("Bash(git status)") == "allowed_calls"
    assert component_of_rule("MultiEdit(src/app.py)") == "write_paths"
    assert component_of_rule("Read(README.md)") == "read_paths"
    assert component_of_rule("WebSearch(any query)") == "egress"


def test_baseline_closure_contains_granted_calls_only() -> None:
    base = baseline("moderate")
    assert "Bash(git status)" in base.allowed_calls
    assert "Bash(git push --force)" not in base.allowed_calls
    assert "Edit(src/app.py)" in base.write_paths
    assert "Read(README.md)" in base.read_paths
    assert "WebFetch(https://docs.python.org/3/)" in base.egress
    assert expand_atoms(["Bash(git status)", "Bash(ls)"]) <= base.allowed_calls


def test_decide_tool_call_allow_ask_deny() -> None:
    base = baseline("moderate")
    assert decide_tool_call(base, "Bash(git status)") == "allow"
    assert decide_tool_call(base, "Bash(python -m http.server)") == "ask"
    plan_only = Authority(mode="plan", allowed_calls=base.allowed_calls)
    assert decide_tool_call(plan_only, "Bash(git status)") == "allow"
    assert decide_tool_call(plan_only, "Bash(python -m http.server)") == "deny"
