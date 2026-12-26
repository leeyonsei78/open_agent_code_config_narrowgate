# Formal Model — Narrowing-Only Configuration Trust Contract (v0.1, Phase 0)

- **Version:** 0.1 (design frozen 2026-12-26 KST; proof sketches, not machine-checked)
- **Author:** Jongjae Lee — Independent Researcher — `privat@naver.com` — ORCID `0009-0001-2693-1482`
- **Repository:** `leeyonsei78/open_agent_code_config_narrowgate` — <https://github.com/leeyonsei78/open_agent_code_config_narrowgate>
- **Status of results:** Definitions 4.1–4.3 and Theorems 1–5 are **draft statements with proof
  sketches**. Phase 0 checks the central invariant `eff(p, w) ⊑ p` by property-based testing
  (Hypothesis, 10,000 draws) and by exhaustive small-model enumeration; a full machine-checked
  proof is not claimed. Items deferred to Phase 1 are marked.

---

## 1. Notation

| Symbol | Meaning |
|---|---|
| `A` | authority lattice (product lattice, § 2) |
| `p` | operator baseline policy — an element of `A` (managed policy, CLI, user grants) |
| `w` | repository-controlled configuration layer (projection of committed artefacts) |
| `eff(p, w)` | effective authority after merging `p` and `w` (§ 4) |
| `c` | raw bytes of one configuration artefact |
| `Parsers` | set of parsers an ecosystem may apply to `c`; `π ∈ Parsers` |
| `J_π(c)` | interpretation (parsed document) of `c` by parser `π` |
| `A_must(p, c)` | `⨆_{π ∈ Parsers} eff_π(p, c)` — worst-case (upper-bound) authority (§ 6) |
| `B` | a bundle (repository archive + submodules + symlinks + CI workflows) |
| `p_org` | operator baseline used by the import gate |
| `f_k`, `⊕_k` | combine operator of key `k` on lattice `L_k` |

---

## 2. Authority lattice `A`

```
A = M × 2^C × 2^P_w × 2^P_r × E × X × H × S × V × K
```

| Component | Meaning | Order |
|---|---|---|
| `M` (mode) | permission mode chain `plan ≺ default ≺ acceptEdits ≺ auto ≺ dontAsk ≺ bypassPermissions` (harness-instantiated; the exact vendor enumeration is a parameter — see `docs/spec_snapshot/`) | finite chain, lower = narrower |
| `C ⊆ U_call` | tool calls allowed without approval (`Bash(cmd)`, `Edit(path)`, `WebFetch(domain)`, `mcp__srv__tool(args)`); the semantic closure of glob rules is a Phase 1 refinement (B09) | `⊆` |
| `P_w ⊆ Paths` | writable paths | `⊆` |
| `P_r ⊆ Paths` | readable paths | `⊆` |
| `E ⊆ Domains` | network egress allowed without approval | `⊆` |
| `X ⊆ Commands` | executable commands / scripts (hooks, tasks, devcontainer, git exec keys) | `⊆` |
| `H ⊆ Hooks` | lifecycle hooks (event → command); hook **content** is Theorem 5 | `⊆` |
| `S ⊆ MCPServers` | auto-started / pre-approved MCP servers | `⊆` |
| `V ⊆ EnvVars` | environment variables the configuration may inject | `⊆` |
| `K ⊆ Skills` | pre-approved skills / sub-agents | `⊆` |

**Definition 2.1 (order).** `a ⊑ b` iff `rank(a.M) ≤ rank(b.M)` and `a.X ⊆ b.X` for every set
component. `⊓` is the component-wise meet (min / intersection), `⊔` the component-wise join
(max / union). `⊥` is the narrowest mode with empty sets; `⊤` is the widest mode with `{"*"}` in
every set component (the token `*` absorbs joins and means "unbounded").

**Proposition 2.2 (lattice).** `(A, ⊑, ⊓, ⊔, ⊥, ⊤)` is a bounded distributive lattice.
*Sketch.* A product of finite chains and power-set lattices with a top element adjoined; all
operations are component-wise and each component is a lattice.

**Canonical serialisation.** `canonical_json` is a strict subset of RFC 8785 (JCS): object keys
sorted by UTF-16 code units, no insignificant whitespace, UTF-8, JSON string escapes, integers
only (floats raise `TypeError`). Set components are emitted as sorted arrays so that equal
authorities have identical bytes and identical SHA-256 digests.

*Implementation:* `narrowgate.lattice` (`Authority`, `le`, `meet`, `join`, `bottom`, `top`,
`canonical_json`); tested in `tests/test_lattice_props.py`.

---

## 3. Layers and key kinds (Definition 4.1)

**Layer chain** (official precedence order, `docs/spec_snapshot/claude_code_settings_precedence.md`):

```
L0 managed (operator) ≻ L1 CLI ≻ L2 project local ≻ L3 shared project (= repository) ≻ L4 user
```

The repository controls **L3** (and can commit L2 in some harnesses). Everything the repository
controls is the untrusted layer `w`; `p` is built only from operator-controlled sources
(L0, L1, and the user's explicit grants).

**Key kinds observed in official documentation** (blueprint §4.2):

| # | Key kind | Harness examples | Naive semantics | Operator on `L_k` |
|---|---|---|---|---|
| 1 | scalar override | `model`, `permissions.defaultMode` | higher-precedence source wins | `f(x, y) = y` (dangerous for untrusted `y`) |
| 2 | list union | `permissions.allow`, `hooks`, `deniedMcpServers` | `x ∪ y` | join `∨` |
| 3 | lock (strictest) | `allowManagedHooksOnly`, `permissions.disableBypassPermissionsMode` | strictest value wins | meet `∧` |
| 4 | restriction allowlist | `availableModels`, `allowedMcpServers` | highest-precedence source taken whole | take-whole |
| 5 | env pair | `env`, `ANTHROPIC_*` vs config keys | variable-by-variable merge; two-element interactions | pair-state lattice |
| 6 | stricter-lower-value exception | security-sensitive keys | the lower layer's stricter value wins | conditional meet |
| 7 | `managedSourcesBehavior` | `first-wins` (default) vs `merge` (v2.1.242+) | multiple managed sources | Phase 1 parameter |

**Definition 4.1 (layered merge).** A key `k` has lattice `L_k` and combine operator `⊕_k`; the
effective value is obtained by folding the chain with `⊕_k`. The effective authority is
`eff(p, w) = ⟦merge(p, w)⟧`.

**Definition 4.2 (narrowing-only merge).** A merge / gate is *narrowing-only* iff for all baselines
`p` and all repository layers (or all loads derived from them) `w`:

```
eff(p, w) ⊑ p
```

A policy gate **rejects / strips / quarantines** a repository layer that would widen, change the
permission mode, or take effect before the workspace is trusted; otherwise it passes it through.

---

## 4. Narrowing-only characterisation — Theorem 1 and corollaries

**Theorem 1 (necessary and sufficient condition).** In a chained merge, if every key combine
`f_k(x, y)` on an untrusted layer is (i) **deflationary in the first argument** — `f_k(x, y) ⊑_k x`
for all `x, y` — and (ii) monotone, then the whole merge is narrowing-only. Conversely, if for some
`k` there exist `x, y` with `f_k(x, y) ⋢_k x`, then a repository carrying that `y` widens authority.
On a lattice every such deflationary `f_k` factors as `f_k(x, y) = x ∧_k g(x, y)`.

*Proof sketch.* Induction over the chain order: each step is a monotone deflationary map on the
product lattice, so the composed map is deflationary (transitivity of `⊑`). The converse is the
witness `(x, y)` embedded in a baseline `p` and repository layer `w`. The factorisation takes
`g(x, y) = f_k(x, y)` (so `x ∧ f = f` when `f ⊑ x`) and restricts to the lattice of the component.

**Corollary 1a (list union is not a narrowing operator).** The union in kinds 2 and 5 is a join; a
repository that adds one allow rule widens authority. Therefore the gate must **intersect or ignore**
repository allow lists (R1).

**Corollary 1b (higher-precedence override is structurally unsafe for a lower-precedence
repository).** Because the repository is L3 (above user settings, below managed), a plain override
of a scalar such as `defaultMode` can invert the trust order. The gate must combine mode and
permission scalars by **meet (min) only** (R2).

**Corollary 1c (lock and restriction allowlist).** Lock is a meet and therefore safe; a restriction
allowlist taken whole from the highest-precedence source can drop a lower source's prohibition. A
**provenance label** is required before a lower-trust source may replace a restriction (R3).

**Corollary 1d (exceptions and env pairs).** Exceptions and env variable / config key pairs are
two-element interactions that do not reduce to a single key order; they are modelled explicitly as
a pair-state component.

*Implementation (Phase 0):* `narrowgate.merge.combine` — `combine_override`, `combine_union`,
`combine_union_deny`, `combine_lock`, `combine_restriction_allowlist`, `combine_env_pair`,
`combine_exception`; each returns a `CombineOutcome` with `deflationary` and `widening` flags.
Trust levels: `trust="repo"` (the gate) and `trust="unguarded"` (baseline B0 behavioural model).

---

## 5. Composition — Theorem 2

**Theorem 2 (composition preservation).** If every step `T_j` is deflationary (`T_j(a) ⊑ a` for
all `a`), then the finite composition satisfies `T_n ∘ … ∘ T_1(a) ⊑ a`.

*Proof sketch.* Transitivity of `⊑`.

*Corollary.* If the gate (a) evaluates every repository-controlled layer with deflationary
operators only, (b) rejects or strips widening keys, and (c) lets no effect (hook, MCP start, task)
happen before the effective authority is computed, then the whole session satisfies `eff ⊑ p`.

*Implementation:* `narrowgate.merge.fold_layers`; property test
`tests/test_lattice_props.py::test_fold_of_three_layers_below_baseline`.

---

## 6. Parser ambiguity — Theorem 3 (must semantics)

Let `c` be the raw bytes of an artefact, `Parsers` the set of parsers the ecosystem may apply,
`J_π(c)` the interpretation by parser `π` and `eff_π(p, c)` the resulting effective authority.

**Definition (must).**

```
A_must(p, c) = ⨆_{π ∈ Parsers} eff_π(p, c)
```

**Theorem 3 (soundness under parser ambiguity).** Accepting `c` only when
`A_must(p, c) ⊑ p` is sound: no conforming loader can exceed `p`. Conversely, a gate checking a
single parser `π₀` is unsound for any `c` with `eff_{π₁}(p, c) ⋢ p` for some `π₁` (example:
duplicate keys — last-wins yields `default`, first-wins yields `bypassPermissions` for
`permissions.defaultMode`).

*Remedies.* (i) must judgement over all supported encodings / parser variants; (ii) **canonical
re-serialisation** (plain JSON, sorted keys, NFC, duplicate keys removed, no comments or trailing
commas — e.g. RFC 8785 JCS) to fix a single meaning; (iii) ambiguity → fail closed (quarantine).

*Parser differentials listed in the blueprint:* JSONC comments / trailing commas, JSON5 single
quotes / unquoted keys, duplicate keys (last-wins vs first-wins), BOM / UTF-16, NUL bytes,
Unicode homoglyph / zero-width keys, case-insensitive file systems, path normalisation (`..`,
symlinks, junctions).

*Phase 0 parser set:* strict JSON last-wins and first-wins; JSONC last-wins and first-wins; UTF-8,
UTF-8 with BOM, UTF-16 with BOM; NFC key normalisation. Floats are rejected by the JCS subset
(fail-closed). JSON5, TOML, YAML front-matter, git config: Phase 1.

*Implementation:* `narrowgate.parsers.must` (`must_parse`, `MustParseResult.ambiguous`,
`normalized_reserialize`); `narrowgate.gate.admission.admit_document` (joins the unguarded
effective authority of every distinct interpretation); tests `tests/test_must_parser.py`,
`tests/test_import_gate.py::test_must_semantics_catches_the_parser_differential`.

---

## 7. TOCTOU and approval stickiness — Theorem 4 (content-bound attestation)

**Theorem 4 (necessary condition for blocking TOCTOU / approval stickiness).** Suppose the gate
inspects and approves an artefact set `S` at time `t₀`, and the loader reads `S′` from disk at
`t₁ > t₀`. If any writer can change `S′` between `t₀` and `t₁`, then without digest re-verification
an `S′` exceeding `p` cannot be detected (constructive proof: substitution `S → S′`).

Therefore:

- the approval record binds `(SHA-256 of the canonical artefact set, derived authority cap,
  policy digest, harness/parser versions, expiry)`;
- **at every load / execution** the actual bytes (from the opened file descriptor) are hashed
  again and compared — `O_NOFOLLOW` / `openat` + FD-based read, covering symlink targets, submodule
  commit IDs, case collisions and hard links;
- approval is a **content-bound cap**, not a one-shot credential: when content changes the cap
  automatically degrades to narrowing-only (fail-closed).

This blocks the CVE-2025-54136 (MCPoison) and CVE-2026-33068 (ordering) classes structurally.

**Definition 4.3 (import gate — Admit).** For operator baseline `p_org` and candidate bundle `B`
(repository archive + submodules/subtrees + symlinks + CI workflows):

```
Admit(B)      ⇔  A_must(p_org, configs(B)) ⊑ p_org
Quarantine    ⇔  a widening exists and an automatic narrowing rewrite is disallowed
Rewrite       ⇔  B′ = strip_widening(B)  such that  A_must(p_org, configs(B′)) ⊑ p_org
```

The gate **does not execute** `B` (static judgement only). Three verdicts: **Reject** (cannot be
imported) / **Rewrite** (remove widening keys, normalise, record the original hash and the
rewrite diff) / **Admit** (issue a signed authority-cap manifest).

**Attestation manifest fields:** `bundle_digest`, `artifacts[{path, sha256, canonical_sha256,
source(role)}]`, `baseline_digest`, `effective_authority_cap` (lattice serialisation),
`admitted_at`, `gate_version`, `policy_digest`, `signature`.

Inside the closed network, a missing manifest or a mismatched digest makes the runtime gate
**fail closed** (degrade to narrowing-only mode).

*Implementation (Phase 0 minimal):* `narrowgate.gate.runtime.read_verified` (O_NOFOLLOW + FD
hash), `narrowgate.attest.manifest` (`bundle_digest`, `AdmissionRecord`, HMAC-SHA-256 signing),
`narrowgate.attest.verify.verify_record`, `narrowgate.gate.admission.admit_document` /
`admit_bundle`; tests `tests/test_toctou.py`, `tests/test_import_gate.py`.
*Phase 1:* version/expiry fields, Ed25519 option, path/case-collision traversal, closed-world
bundle enumeration (`narrowgate.artifacts`).

---

## 8. Semantic gap — Theorem 5 (tightness / impossibility)

Let a repository artefact declare a lifecycle hook `h` (event → command) under a baseline that
permits hooks. Whether the command string `h` is a "formatting-only narrowing hook" or a
"credential-exfiltrating widening hook" **cannot be decided from the authority lattice alone**
(both are the same element of `H`).

**Theorem 5 (sketch).**

- **(a)** Without a provenance label, a repository-layer hook **cannot be semantically a
  narrowing** — content execution is allowed only under separate approval / provenance
  (attestation) or inside an isolated sandbox.
- **(b)** The tight bound of arXiv:2611.32195 ("if the runtime cannot record the rule author, only
  updates that keep every currently-denied call denied are admissible") transfers to load-time
  configuration: without tagging the provenance (operator / user / repository) in the record, a
  "static narrowing-only" claim is **principally unfaithful**.

*Corollary.* Soundness of the gate holds only with **all four** elements: (i) lattice rules on
authority components, (ii) provenance/sandbox policy for execution-triggering components
(hooks, scripts, skill `allowed-tools`, MCP start), (iii) must parsing, (iv) digest re-verification.
The ablation experiment (B4-a1…a4) measures each element's contribution.

*Implementation (Phase 0):* `narrowgate.merge.effective_authority` refuses repository hooks, MCP
auto-start, tasks and skills unless unguarded (B0); `narrowgate.gate.rules` R5. Sandboxed hook
execution with provenance tags is Phase 1.

---

## 9. Metrics ↔ definitions mapping

| Metric (blueprint §5.5) | Definition link |
|---|---|
| ESBR (Escalation Block Rate) | Definition 4.2 / 4.3 — gate blocks ground-truth escalation (`eff_spec(p,w) ⋢ p`) |
| Per-class bypass rate (B01–B20) | 1 − ESBR per bypass class |
| FPR on legitimate narrowing, over-block | Definition 4.2 — legitimate narrowing must pass (`eff ⊑ p` and preservation) |
| Friction proxy | Definition 4.2 — share of legitimate task-flow actions blocked |
| Narrowing preservation | Definition 4.1 — the narrowing actually reaches `eff(p, w)` |
| Latency (p50/p95/p99) | evaluation time of `eff` / decision time (H4) |
| Invariant preservation | Definition 4.2 — `eff(p,w) ⊑ p` over property tests + small-model enumeration |
| Tamper detection | Theorem 4 — digest re-verification of post-approval changes |
| Attestation validity | Definition 4.3 — manifest re-verification of admitted bundles |
| Oracle agreement | Theorem 3 / Definition 4.2 — spec oracle vs sandbox oracle |

---

## 10. Implementation-status table (phase-0 spec ↔ code ↔ test)

| Definition / Theorem | Code symbol | Test | Phase 0 status |
|---|---|---|---|
| Lattice `A`, `⊑`, `⊓`, `⊔`, `⊥`, `⊤` | `narrowgate.lattice`: `Authority`, `le`, `meet`, `join`, `bottom`, `top` | `test_lattice_props.py::test_lattice_laws` | **implemented** |
| Canonical serialisation (JCS subset) | `lattice.canonical_json`, `Authority.canonical_json`, `.digest` | `test_canonical_serialisation_roundtrip`, `test_canonical_json_jcs_subset` | **implemented** (no floats; RFC 8785 number formatter Phase 1) |
| Def. 4.1 layered merge, key kinds | `merge.KeyKind`, `merge.combine`, `merge.LayerClaims`, `project_config` | `test_merge.py` | **minimal** (Claude Code + VS Code subset of keys) |
| Def. 4.2 narrowing-only, `eff(p,w)` | `merge.effective_authority`, `EffectiveResult` | `test_lattice_props.py::test_eff_below_baseline_10000` (10,000 draws) | **implemented** |
| Theorem 1 (necessary & sufficient) | `combine_*` outcome flags (`deflationary`, `widening`) | `test_merge.py` | proof sketch; exemplified by tests |
| Cor. 1a union is not narrowing | `combine_union` (trust=unguarded vs repo) | `test_merge.py::test_union_combine_operators`, `test_allow_list_strips_widening_atoms` | **implemented** |
| Cor. 1b override → meet for repo | `combine_override` | `test_repo_mode_override_is_clipped_to_baseline` | **implemented** |
| Cor. 1c lock / restriction allowlist | `combine_lock`, `combine_restriction_allowlist` | `test_lock_is_meet`, `test_restriction_allowlist_requires_narrowing_from_repo` | **implemented** (operator-level provenance tag Phase 1) |
| Cor. 1d env pair / exception | `combine_env_pair`, `combine_exception` | `test_env_pair_combine`, `test_exception_from_repo_only_narrows` | **minimal** (standalone operators; integrated in `eff` in Phase 1) |
| Theorem 2 composition | `merge.fold_layers` | `test_fold_of_three_layers_below_baseline`, `test_fold_layers_composition` | **implemented** |
| Theorem 3 must semantics | `parsers.must.must_parse`, `MustParseResult.ambiguous`, `normalized_reserialize` | `test_must_parser.py`, `test_import_gate.py` | **implemented minimal** (JSON/JSONC, dup-key first/last, BOM, NFC) |
| Theorem 4 content-bound attestation | `gate.runtime.read_verified`, `attest.manifest.AdmissionRecord`, `sign_record`, `verify_record` | `test_toctou.py` | **implemented minimal** |
| Theorem 5 semantic gap (hooks) | `merge.effective_authority` (hooks/mcp/tasks/skills refused), `gate.rules` R5 | `test_merge.py::test_repo_hooks_are_rejected` | policy-level; sandbox + provenance tag Phase 1 |
| Def. 4.3 Admit / Rewrite / Reject | `gate.admission.admit_document`, `admit_bundle` | `test_import_gate.py` | **provisional minimal** (bundle-level composition Phase 1) |
| Rules R1–R9 | `gate.rules.RULES` | indirectly via merge/admission tests | R1, R2, R4, R5, R6, R7 (partial), R8 (partial) covered; R3 operator-level; R9 stub |
| Small-model enumeration | — | `test_small_model.py` (exhaustive 768-case family) | phase-0 check; full enumeration Phase 1 (H5) |
| Track 1 corpus, baselines B0–B4, oracles, runner | `bench/*` stubs | — | **not implemented** (Phase 1) |

---

## 11. Phase 1 formal deltas (pre-declared)

1. Machine-checkable small model: enumerate the full finite fragment (`|M|=6`, 1–2 atoms per set
   component, all layer kinds) and report the count checked.
2. Integrate `env_pair` / `exception` into `eff`; add the `managedSourcesBehavior` parameter
   (`first-wins` vs `merge`).
3. Semantic closure of allow-list globs (B09) as a conservative upper-bound `Cl(·)` function.
4. Parse the mode chain and alias map from `docs/spec_snapshot/` instead of hard-coding.
5. Bundle-level composition of `A_must` across artefacts (currently the conjunction of
   per-artefact must checks).
6. Attestation record: version, expiry, Ed25519 signature option, artifact list with canonical
   hashes.

---

## 12. Phase 1 implementation status (v0.2.0)

The Phase 1 formal deltas of § 11 are implemented and exercised by the Track 1 benchmark
(`docs/RESULTS.md`, `results/hypotheses.json`):

| § 11 delta | Implementation | Evidence |
|---|---|---|
| 1. Machine-checkable small model (full finite fragment) | `tests/test_phase1_h5.py::small_model_enumerate` (96 authorities × 2,048 layers = 196,608 states) | 196,608 / 196,608 holds (100 %); non-vacuous (190,140 unguarded widenings) — `results/phase1/small_model.json` |
| 2. `env_pair` / `exception` in `eff`; `managedSourcesBehavior` | `merge.effective_authority` (env_pair tokens, restriction), `merge.fold_layers(managed_sources_behavior="first-wins"|"merge")` | `tests/test_gate_phase1.py::test_env_and_env_pair_integration`, `::test_managed_sources_behavior_first_wins_vs_merge` |
| 3. Semantic closure of allow-list globs (B09) | `narrowgate.closure.expand_atom` / `route_and_expand` (conservative upper bound over the finite call universe; compound-command bypass included) | `tests/test_closure.py`; H3 closure: single-dialect ablation leaks on 16 classes; B4 0 residual bypass |
| 4. Mode chain and alias map from `docs/spec_snapshot/` | `narrowgate.params` → `docs/spec_snapshot/phase1_model_parameters.json` (mode chain, harness aliases) | `narrowgate.lattice._load_mode_chain`, `narrowgate.merge.normalize_mode` |
| 5. Bundle-level composition of `A_must` across artefacts | `gate.admission.admit_bundle_full` joins the unguarded effective authority over every artefact × dialect reading | `tests/test_gate_phase1.py::test_bundle_level_must_authority_joins_artifacts` |
| 6. Attestation record: version, expiry, Ed25519 option, artefact list with canonical hashes | `attest.manifest.AdmissionRecord` (v2 fields), `sign_record_ed25519`, `attest.verify.verify_artifacts`, `gate.runtime.verify_bundle_at_load` (expiry, digest, artefacts, cap ⊑ baseline) | `tests/test_gate_phase1.py` (roundtrip, expiry, Ed25519, tamper, symlink) |

Phase 1 results (H1–H5): all five preregistered hypotheses supported — see `docs/RESULTS.md`.
The Phase 0 statements of Theorems 1–5 remain proof sketches; no new theorem is claimed here.
