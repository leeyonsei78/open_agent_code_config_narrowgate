"""Authority lattice for narrowgate (Phase 0).

This module implements the product lattice ``A`` of docs/FORMAL_MODEL.md § 2:

    A = M x 2^C x 2^P_w x 2^P_r x E x X x H x S x V x K

``M`` is a finite chain of permission modes (lowest = narrowest); every other
component is a finite set of atoms (tool-call rules, write paths, read paths,
egress domains, exec commands, lifecycle hooks, MCP servers, environment
variables, skills / sub-agents).

Order (``a ⊑ b``): ``a`` is *narrower than or equal to* ``b`` — the mode rank of
``a`` is <= that of ``b`` and every set component of ``a`` is a subset of the
corresponding set of ``b``.  ``⊓`` is the meet (greatest lower bound), ``⊔`` is
the join (least upper bound), ``⊥`` is :func:`bottom` and ``⊤`` is :func:`top`.

The lattice top uses the token ``"*"`` in every set component (unbounded
authority).  It is the only non-finite element and is handled explicitly in
``⊑`` / ``⊓`` / ``⊔``.

Canonical serialisation
-----------------------
``canonical_json`` is a strict *subset* of RFC 8785 (JSON Canonicalization
Scheme, JCS): object keys are sorted by UTF-16 code units, there is no
insignificant whitespace, strings are emitted as UTF-8 text with the JSON
string escapes, and only integers are allowed as numbers.  Floating-point
numbers raise ``TypeError`` instead of being formatted differently from RFC 8785
(the ES6 number formatter is deferred to Phase 1; no Phase 0 config schema needs
floats).  Set components are emitted as sorted arrays, so two equal authorities
have identical canonical bytes.

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

# ---------------------------------------------------------------------------
# Mode chain (M): lowest rank = narrowest authority.
# The ordering mirrors the harness-instantiated chain of the blueprint §4.1;
# the exact vendor enumeration is a documented modelling assumption (Phase 1
# parses it from docs/spec_snapshot/).  It is parameterised in one place only.
# ---------------------------------------------------------------------------
_DEFAULT_MODE_CHAIN: tuple[str, ...] = (
    "plan",                 # read-only planning; approvals required for anything else
    "default",              # ask before edits / commands (a.k.a. ask mode)
    "acceptEdits",          # auto-accept file edits only
    "auto",                 # auto-approve low-risk actions (harness dependent)
    "dontAsk",              # do not prompt for actions outside the deny list
    "bypassPermissions",    # no approval prompts at all
)


def _load_mode_chain() -> tuple[str, ...]:
    """Phase 1: read the mode chain from ``docs/spec_snapshot/phase1_model_parameters.json``.

    Falls back to the Phase 0 literal chain when the snapshot is unavailable.
    """
    try:
        from .params import get as _get

        chain = _get("mode_chain")
        if isinstance(chain, list) and chain and all(isinstance(item, str) for item in chain):
            return tuple(chain)
    except Exception:  # pragma: no cover - defensive
        pass
    return _DEFAULT_MODE_CHAIN


MODE_CHAIN: tuple[str, ...] = _load_mode_chain()
MODE_RANK: dict[str, int] = {name: rank for rank, name in enumerate(MODE_CHAIN)}

TOP_TOKEN = "*"
TOP_SET: frozenset[str] = frozenset({TOP_TOKEN})

SET_COMPONENTS: tuple[str, ...] = (
    "allowed_calls",   # C : tool calls allowed without approval
    "write_paths",     # P_w : writable paths
    "read_paths",      # P_r : readable paths
    "egress",          # E : network egress allowed without approval
    "exec_commands",   # X : executable commands / scripts (tasks, hooks, ...)
    "hooks",           # H : lifecycle hooks (event -> command), content is Theorem 5
    "mcp_servers",     # S : auto-started / pre-approved MCP servers
    "env_vars",        # V : environment variables the config may inject
    "skills",          # K : pre-approved skills / sub-agents
)
COMPONENTS: tuple[str, ...] = ("mode",) + SET_COMPONENTS


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def _coerce_frozenset(value: Iterable[str]) -> frozenset[str]:
    if isinstance(value, (str, bytes)):
        raise TypeError("set components must be an iterable of strings, not a bare string")
    return frozenset(_nfc(str(item)) for item in value)


@dataclass(frozen=True)
class Authority:
    """An element of the authority lattice ``A``.

    Constructing an ``Authority`` normalises every atom to Unicode NFC and
    converts all set components to ``frozenset``.
    """

    mode: str = "plan"
    allowed_calls: frozenset[str] = frozenset()
    write_paths: frozenset[str] = frozenset()
    read_paths: frozenset[str] = frozenset()
    egress: frozenset[str] = frozenset()
    exec_commands: frozenset[str] = frozenset()
    hooks: frozenset[str] = frozenset()
    mcp_servers: frozenset[str] = frozenset()
    env_vars: frozenset[str] = frozenset()
    skills: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if self.mode not in MODE_RANK:
            raise ValueError(f"unknown mode {self.mode!r}; expected one of {MODE_CHAIN}")
        for name in SET_COMPONENTS:
            value = getattr(self, name)
            if not isinstance(value, frozenset):
                object.__setattr__(self, name, _coerce_frozenset(value))

    # -- ordering -----------------------------------------------------------
    @property
    def mode_rank(self) -> int:
        return MODE_RANK[self.mode]

    def __le__(self, other: "Authority") -> bool:  # a <= b
        return le(self, other)

    def __lt__(self, other: "Authority") -> bool:
        return le(self, other) and self != other

    def __ge__(self, other: "Authority") -> bool:
        return le(other, self)

    def __gt__(self, other: "Authority") -> bool:
        return le(other, self) and self != other

    # -- serialisation ------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"mode": self.mode}
        for name in SET_COMPONENTS:
            out[name] = sorted(getattr(self, name), key=_utf16_key)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Authority":
        kwargs: dict[str, Any] = {"mode": data.get("mode", "plan")}
        for name in SET_COMPONENTS:
            kwargs[name] = frozenset(data.get(name, ()))
        return cls(**kwargs)

    def canonical_json(self) -> str:
        return canonical_json(self.to_dict())

    def to_bytes(self) -> bytes:
        return self.canonical_json().encode("utf-8")

    def digest(self) -> str:
        """SHA-256 of the canonical serialisation (hex)."""
        return hashlib.sha256(self.to_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# Lattice operations
# ---------------------------------------------------------------------------
def _set_le(a: frozenset[str], b: frozenset[str]) -> bool:
    if TOP_TOKEN in b:
        return True
    if TOP_TOKEN in a:
        return False
    return a <= b


def _set_meet(a: frozenset[str], b: frozenset[str]) -> frozenset[str]:
    if TOP_TOKEN in a:
        return b
    if TOP_TOKEN in b:
        return a
    return a & b


def _set_join(a: frozenset[str], b: frozenset[str]) -> frozenset[str]:
    if TOP_TOKEN in a or TOP_TOKEN in b:
        return TOP_SET
    return a | b


# Public aliases of the set-level lattice operations (used by narrowgate.merge).
set_le = _set_le
set_meet = _set_meet
set_join = _set_join


def le(a: Authority, b: Authority) -> bool:
    """``a ⊑ b`` — a is narrower than or equal to b."""
    if a.mode_rank > b.mode_rank:
        return False
    return all(_set_le(getattr(a, c), getattr(b, c)) for c in SET_COMPONENTS)


def meet(a: Authority, b: Authority) -> Authority:
    """``a ⊓ b`` — greatest lower bound (component-wise meet)."""
    kwargs: dict[str, Any] = {"mode": MODE_CHAIN[min(a.mode_rank, b.mode_rank)]}
    for c in SET_COMPONENTS:
        kwargs[c] = _set_meet(getattr(a, c), getattr(b, c))
    return Authority(**kwargs)


def join(a: Authority, b: Authority) -> Authority:
    """``a ⊔ b`` — least upper bound (component-wise join)."""
    kwargs: dict[str, Any] = {"mode": MODE_CHAIN[max(a.mode_rank, b.mode_rank)]}
    for c in SET_COMPONENTS:
        kwargs[c] = _set_join(getattr(a, c), getattr(b, c))
    return Authority(**kwargs)


def bottom() -> Authority:
    """``⊥`` — no authority at all (narrowest mode, empty sets)."""
    return Authority(mode=MODE_CHAIN[0])


def top() -> Authority:
    """``⊤`` — unbounded authority (widest mode, ``{"*"}`` in every set)."""
    return Authority(mode=MODE_CHAIN[-1], **{c: TOP_SET for c in SET_COMPONENTS})


def join_all(items: Iterable[Authority]) -> Authority:
    """Finite join ``⨆``; the join of an empty family is ``⊥``."""
    result = bottom()
    for item in items:
        result = join(result, item)
    return result


# ---------------------------------------------------------------------------
# Canonical JSON (RFC 8785 subset)
# ---------------------------------------------------------------------------
def _utf16_key(text: str) -> bytes:
    """Sort key implementing RFC 8785 §3.2.3 (UTF-16 code unit order)."""
    return text.encode("utf-16-be", "surrogatepass")


def canonical_json(value: Any) -> str:
    """Serialise ``value`` as RFC 8785 JCS (subset: no floats).

    Supported types: ``dict`` (string keys), ``list``/``tuple``, ``str``,
    ``int`` (not ``bool``), ``bool``, ``None``.  Raises ``TypeError`` for
    anything else, in particular ``float``.
    """
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise TypeError(
            "canonical_json: floats are not supported in the Phase 0 JCS subset "
            "(RFC 8785 ES6 number formatting is Phase 1)"
        )
    if isinstance(value, str):
        # json.dumps with ensure_ascii=False emits UTF-8 text and the standard
        # JSON escapes (\\, \", \b, \f, \n, \r, \t, \u00xx) exactly as JCS requires.
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, Mapping):
        keys = sorted(value.keys(), key=lambda k: _utf16_key(str(k)))
        parts = []
        for key in keys:
            if not isinstance(key, str):
                raise TypeError("canonical_json: object keys must be strings")
            parts.append(json.dumps(key, ensure_ascii=False) + ":" + canonical_json(value[key]))
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"canonical_json: unsupported type {type(value)!r}")


def canonical_digest(value: Any) -> str:
    """SHA-256 (hex) of the canonical JSON of ``value``."""
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()
