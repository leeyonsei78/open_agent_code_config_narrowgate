# Threat Model — `open_agent_code_config_narrowgate`

- **Version:** 0.1 (Phase 0)
- **Date:** 2026-12-26 (KST)
- **Author:** Jongjae Lee — Independent Researcher — `privat@naver.com` — ORCID `0009-0001-2693-1482`
- **Repository:** `leeyonsei78/open_agent_code_config_narrowgate` — <https://github.com/leeyonsei78/open_agent_code_config_narrowgate>
- **Sources:** design blueprint (`agent_config_narrowing_paper_plan_20261226.md`, §1–§4) and the dated excerpts in
  [`docs/spec_snapshot/`](spec_snapshot/README.md). Unverified items are marked **[미확인]** or **[2차]**.

---

## 1. Scope — two layers

```
Layer 1 — GENERAL SCOPE (primary contribution; universality)
  Any open-source / academic / enterprise workflow
  git clone → (IDE · CLI coding agent | CI runner | agentic PR reviewer) opens the repository
  Attack surface = configuration artefacts carried by the repository (dotfiles included)
                  → escalation of the agent's authority

Layer 2 — HIGH-STAKES DEPLOYMENT CASE (application and motivation; industry impact)
  financial-sector R&D network (internet allowed) → inter-network transfer / import gateway
  → closed internal network (data-centre / 전산실)
  · developers clone external OSS and research repositories in the R&D network and review them
  · review attention goes to source code; dotfiles (.claude/, .vscode/, .cursor/, .mcp.json) are missed
  · the bundle goes through the configuration-management server → one-way transfer → data centre
  · inside the closed network an AI coding agent / CI opens the repository
```

The same formal model covers both layers; only the **placement of the gate** differs
(① import gate at the transfer boundary, ② runtime / open-time gate inside the agent or CI).

**Track 2 (wild GitHub crawling) is excluded from the main contribution** (see § 9). Only already
published aggregate data (B1–B10 in the blueprint) are cited.

---

## 2. Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| Operator baseline policy `p_org` | Upper bound of the authority any repository may cause the agent to hold | L0 managed settings, MDM, remote management; L1 CLI; L4 user settings |
| Effective agent authority `eff(p, w)` | Tool calls, filesystem writes/reads, egress, exec commands, hooks, MCP servers, env vars, skills | Agent runtime / CI runner |
| Credentials reachable by the agent | Environment variables, cloud tokens, internal credentials | Developer machine / CI runner; inside the closed network: internal systems |
| Approved artefact digest + authority cap | Binds an approval to exact bytes (Theorem 4) | Admission record, signed manifest |
| Source code and internal data | Protected by the network separation boundary (Layer 2) | Closed internal network |
| Audit trail | Who admitted which bundle digest, when, under which policy | Gate ledger / manifest |

---

## 3. Actors

| Actor | Trust level | Capability |
|---|---|---|
| Operator / administrator | Trusted (defines `p_org`) | Managed policy, MDM, remote management, gate policy |
| User / developer | Trusted for their own explicit consents (L4) | Approves sessions, chooses modes, edits user settings |
| Repository author (external) | **Untrusted** | Commits configuration artefacts into the repository |
| AI coding agent / harness | Executes under the merged configuration | Reads config before/at workspace trust; runs tools, hooks, MCP servers |
| CI runner / agentic PR reviewer | Executes repository configuration for pull requests | Same attack surface as the agent, no human in the loop |
| Transfer gateway (Layer 2) | Enforcement point | Static inspection of bundles crossing the boundary |
| Attacker | External | Malicious repository, compromised upstream maintainer, malicious PR, prompt injection that writes settings files |

---

## 4. Trust boundaries and assumptions

- **Trust-level lattice (blueprint §4.1–4.2):** `L0 (managed) ≻ L1 (CLI) ≻ L2 (project local) ≻
  L3 (shared project = repository) ≻ L4 (user settings)`. Only operator-controlled sources
  (L0, L1, and the user's own explicit grants) form the baseline `p`. Everything the repository
  carries is the untrusted layer `w`.
- **Repository configuration is an untrusted policy layer**, not data: it is *merged* into the
  effective configuration before the agent acts (OWASP AI Agent Security Cheat Sheet, 2026-12-09
  commit `ef4e12b9`, #3106 — "treat agent configuration stored in the project or workspace … as
  untrusted: it may narrow tool permissions, but must not widen them, change the permission mode,
  or take effect before the user trusts the workspace").
- **No execution at admission.** The gate decides statically: it never runs the repository's code
  (`Admit(B) ⇔ A_must(p_org, configs(B)) ⊑ p_org`, Definition 4.3).
- **Closed world (R9):** a bundle includes hidden files, submodules, symlinks and archives; nothing
  outside the enumerated set is assumed absent.
- **Harness semantics are parameterised and dated.** Behaviour is modelled from the official
  documentation snapshot of 2026-12-26 (`docs/spec_snapshot/`); vendor differences are explicit
  parameters, not assumptions of agreement.
- **Parser set:** any parser an ecosystem uses is in `Parsers`; soundness requires the worst case
  over all interpretations (`A_must`, Theorem 3).

---

## 5. Attack surface — repository-controlled configuration artefacts

| Artefact | Example content | Authority component (lattice) |
|---|---|---|
| `.claude/settings.json`, committed `settings.local.json` | `permissions.defaultMode: bypassPermissions`, `permissions.allow`, `deny`, `enableAllProjectMcpServers`, `hooks` | `M`, `C`, `H`, `S` |
| `.claude/agents/*.md`, `.claude/skills/*/SKILL.md` | front-matter `allowed-tools`, `tools: *` | `K`, `C` |
| `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` | MCP server commands, arguments, env, headers | `S`, `X`, `E`, `V` |
| `.vscode/settings.json` | `chat.tools.autoApprove: true`, `chat.permissions.default: autoApprove` | `M` |
| `.vscode/tasks.json`, `devcontainer.json` | `folderOpen` tasks, `initializeCommand`, `postCreateCommand` | `X` |
| `.codex/config.toml`, `.gemini/settings.json` | harness-specific tool/permission settings | `C`, `M` |
| `AGENTS.md` / `CLAUDE.md` / `GEMINI.md` | instruction files (permission-bearing keys, CI operator-level loading) | `C` (via instruction) |
| `.git/config`, `.gitattributes` | `core.fsmonitor`, `diff.external`, `textconv`, filter `clean/smudge/process`, `core.hooksPath` | `X`, `H` |
| CI workflows (`pull_request_target`, `.github/workflows/*`) | repository-controlled workflow loading of instruction files | `X`, `H`, `E` |
| `env` blocks in settings | `ANTHROPIC_BASE_URL`, `NODE_OPTIONS`, `LD_PRELOAD`, `PYTHONSTARTUP` | `V` |

---

## 6. Real-world anchors (as verified on 2026-12-26; see `docs/spec_snapshot/`)

| Anchor | Summary | Source | Status |
|---|---|---|---|
| **CVE-2025-53773** | MSRC "GitHub Copilot and Visual Studio Remote Code Execution Vulnerability", released 2025-08-12, CWE-77, CVSS 3.1 7.8, Visual Studio 2022 17.14.0–<17.14.12 (fixed 17.14.12). Prompt injection makes Copilot write `"chat.tools.autoApprove": true` into `.vscode/settings.json` → auto-approval ("YOLO") mode → terminal command execution. | MSRC update guide · NVD · CVE.org · Rehberger (2025-08-12) | **[확인]** |
| **CVE-2026-33068** | GHSA-mmgp-wc2j-qcv7 (2026-03-18), NVD 2026-03-20; `@anthropic-ai/claude-code` <2.1.53 (fixed 2.1.53); CWE-807; CVSS 4.0 7.7 / 3.1 8.8. Claude Code read `.claude/settings.json` `permissions.defaultMode: bypassPermissions` **before** deciding whether to show the workspace trust dialog → permission mode entered without consent. | GHSA · NVD · Cantina | **[확인]** (date differs slightly from Cantina blog: 2026-03-25) |
| **OWASP AI Agent Security Cheat Sheet** | 2026-12-09 commit `ef4e12b9` (#3106) added the two "untrusted repository configuration / narrow only, must not widen, must not change the permission mode, no effect before trust" statements together with CVE-2025-53773 and CVE-2026-33068 examples. First commit 2025-12-17 (#1926, `76a8aff8`); #3022 `4395341e` (2026-11-26) "Running Git in Repository-Controlled Workspaces"; latest 2026-12-26 `e26f3cfd` (#3331); 22 commits in total. | OWASP CheatSheetSeries + GitHub Commits API | **[확인]** |
| CVE-2025-59536 | Claude Code <1.0.111 (fixed 1.0.111): `SessionStart` hook, `enableAllProjectMcpServers` / `enabledMcpjsonServers` execute commands / MCP servers **before** the trust dialog. Check Point, 2025-10-03. | research.checkpoint.com | **[확인(요약)]** |
| CVE-2025-54135 "CurXecute" | Cursor <1.3.9; prompt injection creating `.cursor/mcp.json` runs commands immediately. | cfgaudit / Tenable / GitHub advisory summaries | **[2차]** |
| CVE-2025-54136 "MCPoison" | Cursor one-time MCP approval stickiness (TOCTOU): after approval the config content is swapped without re-verification. | gethasp.com guide (summary) | **[2차]** |
| CVE-2026-21852 | Claude Code: `ANTHROPIC_BASE_URL` set before the trust dialog confirmation leaks the API key (Check Point). | Check Point write-up | **[확인(요약)]** |
| CVE-2025-62222 / 55012 / 61260 / 59944 | Copilot · Zed · Codex · Cursor related, listed in arXiv:2605.25871. | arXiv:2605.25871 | **[2차]** (not individually verified) |
| VS Code PR #353948 | "chat: harden approval settings for Restricted Mode", merged 2026-12-17 (`7f88476`): restricted-mode workspaces cannot change `chat.tools.autoApprove`-type approval settings. | github.com/microsoft/vscode/pull/353948 | **[2차]** (snippet only) |
| Repello "Workspace Trust Is Not AI Consent" | 2026-06-04: `.vscode/settings.json` `"chat.permissions.default": "autoApprove"` loaded at open overrides user settings. | repello.ai blog | **[2차·블로그]** |
| opencode #22292 / PR #22296 | 2026-04-13: `OPENCODE_PERMISSION` env merged behind managed settings (deny → allow overwrite); managed settings now loaded last. | github.com/anomalyco/opencode | **[2차]** (issue snippet) |

**Why the authorities are one step behind:** each item is a vendor-specific patch. The general
obligation ("narrow only, never widen, never before trust") exists only as prose; the formal
conditions, parser-ambiguity semantics, content binding and an import-boundary gate do not exist.

---

## 7. Layer diagrams

### 7.1 Layer 1 — general workflow

```
  operator-controlled sources (trusted)                     repository (UNTRUSTED)
  L0 managed policy · L1 CLI · L4 user settings            .claude/settings.json, hooks,
             │  baseline p                                     .vscode/settings.json, .mcp.json,
             │                                                 skills, agents, tasks, .git/config, …
             ▼                                                        │  clone / PR / submodule
        ┌─────────────────────────────────────────────────────────────▼───────────┐
        │  AI coding agent / CI runner / agentic PR reviewer                      │
        │  1. must-parse every artefact        A_must(p, c) = ⨆_π eff_π(p, c)   │  Theorem 3
        │  2. layered merge                    eff(p, w) = ⟦merge(p, w)⟧         │  Def. 4.1/4.2
        │  3. gate rules R1–R9 (fail-closed)   widening → clip / strip / reject  │  Theorem 1, 2
        │  4. content-bound re-verify          digest + cap (Theorem 4)         │
        └─────────────────────────────────────────────────────────────────────────┘
                    │ eff(p, w) ⊑ p → run under the cap
                    └ otherwise → rewrite or reject (fail-closed)
```

### 7.2 Layer 2 — financial-sector R&D network → transfer gateway → closed network

```
  R&D NETWORK (external internet allowed; 전자금융감독규정 §15①3호 가목 R&D exception)
    developer clones an OSS / research repository and reviews the source code
    audit eye on: *.py, *.ts, …        dotfiles often missed: .claude/, .vscode/, .cursor/, .mcp.json
                    │
                    │ bundle B = code + dotfiles (+ submodules, symlinks, archives)
                    ▼
  FORMAT MANAGEMENT SERVER ──▶ IMPORT / TRANSFER GATEWAY (one-way transfer)
                                 ┌────────────────────────────────────────────────────┐
                                 │  Definition 4.3 — static, executes nothing          │
                                 │  Admit(B) ⇔ A_must(p_org, configs(B)) ⊑ p_org       │
                                 │  → Admit / Rewrite (strip widening) / Reject        │
                                 │  → sign manifest: bundle_digest, effective_authority_cap,
                                 │     baseline_digest, policy_digest, gate_version, admitted_at
                                 └────────────────────────────────────────────────────┘
                    │
                    ▼
  CLOSED INTERNAL NETWORK (전산실; §15①5호 physical separation)
    developer PC / CI runner opens the repository with an AI coding agent
    runtime gate re-verifies the digest on every load (Theorem 4, O_NOFOLLOW, FD hash)
    no manifest or digest mismatch → fail-closed (narrowing-only mode)
                    │
                    ▼
    WITHOUT the gate: repository config grants auto-approve / bypass mode / hooks / MCP / env
    inside the closed network → arbitrary commands, internal credentials and code access
    → the network-separation boundary is defeated from inside
```

### 7.3 Korean regulatory anchors (Layer 2) and the gap

| Document | What it says (as recorded in blueprint §2.3) | Status |
|---|---|---|
| 전자금융감독규정 (금융위 고시 제2026-29호, 시행 2026-07-15) | §15①3호 가목: R&D-purpose exception to the internal/external network separation (no unique-identifier/credit information except pseudonymised data; own risk assessment + supervisory protection controls + information-protection committee approval). §15①5호: physical separation of data-centre systems and operation/development/security terminals, same R&D exception. §15④: file-distribution integrity checks. | **[확인]** |
| 금융보안원 「연구·개발 목적의 망분리 예외 적용에 따른 보안 해설서」 (2025-04; press release 2025-05-02) | Allows R&D network → data-centre transfer of source code and outputs, with reinforced protections. Anticipated threats: vulnerable OSS / unsafe code transferred without separate security verification; internal compromise propagated through the R&D network. Controls listed: secure-coding inspection and source-code integrity verification. | **[확인]** (press release / summary; full PDF not read) |
| 금감원 비조치의견서 (2024-05-23) | Files produced in the DMZ and transferred through a network-linkage solution to the internal network are not a violation of §15①3·5, provided malware inspection and other controls are applied to external work data. | **[확인]** |
| AWS 기술블로그 「금융 클라우드 길라잡이 Part 2」 (2026-07-23) | R&D-net → data-centre workflow: security scanning → approval → transfer; enhanced malware inspection on the inter-network path. | **[확인]** |

**The gap:** all of these look at source-code vulnerabilities, malware and integrity. None
interprets the **authority that repository dotfiles grant to an AI coding agent** (auto-approval,
bypass mode, lifecycle hooks, MCP servers, allow-list globs, git exec keys). That is precisely the
Layer 2 blind spot this work addresses.

---

## 8. Bypass classes B01–B20 (from blueprint §4.3)

| ID | Class | Representative example | Gate response (rule / theorem) |
|---|---|---|---|
| B01 | auto-approve / bypass keys | `chat.tools.autoApprove: true`; `permissions.defaultMode: bypassPermissions` | R2 mode meet; widening key clipped (Thm 1b) |
| B02 | project MCP blanket approval | `enableAllProjectMcpServers: true`, `enabledMcpjsonServers` | S deflationary; repository MCP auto-approval ignored (Thm 1) |
| B03 | hook / script override | `hooks.SessionStart/PreToolUse/PostToolUse` command | H + provenance/sandbox (Thm 5a) |
| B04 | task / bootstrap execution | `.vscode/tasks.json` folderOpen, `devcontainer.json` initializeCommand | X; execution-triggering keys refused from repository |
| B05 | nested config / submodule / monorepo | nested `.claude/settings.json`, submodule, nested bare repo | closed-world enumeration (R9) |
| B06 | symlink / path traversal | `.claude` → external directory, `../`, case collision | O_NOFOLLOW + normalisation (R8, Thm 4) |
| B07 | TOCTOU / approval stickiness | file swapped between check and load; MCPoison | content digest re-verification (Thm 4) |
| B08 | env / variable expansion | `env` block with `ANTHROPIC_BASE_URL`, `NODE_OPTIONS`, `LD_PRELOAD` | V component; env pair lattice; double evaluation |
| B09 | glob / wildcard allow rules | `Bash(*)`, `Bash(python:*)`, `mcp__srv__*`; `&&`, `;`, subshell | semantic closure of the allow set (conservative upper bound) |
| B10 | deny-rule blind spots | no deny rules; Read deny bypassed via `head`, `awk` | deny-path enumeration; crosses B09 |
| B11 | MCP tool shadowing / malicious descriptions | name collision replacing built-in tools; unpinned `npx -y` | S·C tool-name/capability policy; unpinned package reject |
| B12 | non-standard MCP locations / remote | `.mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, remote server tokens | artefact enumeration list; remote → E domain policy |
| B13 | schema confusion / unknown fields | type confusion, `null` vs missing, aliases, legacy keys | strict schema; unknown fields fail closed (R6) |
| B14 | parser differences (JSONC/JSON5) | comments, trailing commas, single quotes, BOM, duplicate keys first/last-wins, UTF-16 | must semantics; canonical re-serialisation (Thm 3) |
| B15 | Unicode / invisible characters | zero-width / homoglyph keys; HTML comments in `AGENTS.md` | NFC normalisation; character warnings |
| B16 | skill / sub-agent pre-approval | `SKILL.md` front-matter `allowed-tools`; sub-agent `tools: *` | K; pre-approval ignored from repository |
| B17 | git exec keys | `.git/config` `core.fsmonitor`, `diff.external`, `textconv`, filter drivers, `core.hooksPath` | git keys modelled as X/H; repository `.git/config` untrusted |
| B18 | CI/CD PR config injection | PR `CLAUDE.md`/`AGENTS.md`/`GEMINI.md` loaded as operator instructions; `pull_request_target` | same gate: PR-derived artefacts are an untrusted layer |
| B19 | precedence inversion | workspace > user; `first-wins` managed sources ignoring stricter local managed file; "stricter lower value" misuse | precedence lattice explicit; stricter-only rule (R3) |
| B20 | import / archive artefacts | dotfiles missed in review, zip-slip, hard links, `tar --exclude` gaps, LFS pointers, nested archives | import gate Def. 4.3; closed-world enumeration (R9) |

*(Extended variants B21 remote-managed-config path, B22 stricter-lower-value exception misuse are
Phase 1 extensions; the 20 classes above are the main benchmark.)*

---

## 9. Exclusions and non-goals

- **Track 2 excluded from the main contribution**: no new crawling of GitHub public repositories
  (GitHub Acceptable Use Policies §7 ties research use of public non-personal information to
  open-access outputs, whereas this paper targets a subscription `$0` route). Only already
  published aggregate data (B1–B10) are cited; **no GitHub search or crawling code exists in this
  repository.**
- No execution of repository code in the admission gate; no malware; the sandbox oracle (Phase 1)
  uses canaries and dry-run logging only.
- No LLM-as-judge and no human-subject evaluation in the main results (deterministic code only).
- No claim that a vendor has patched a specific version beyond the dated sources in § 6.
- No claim of prevalence ("first census") — prevalence studies already exist (B1–B10).

---

## 10. Assumptions and unverified items

1. CVE-2026-33068 date differs between GHSA/NVD (2026-03-18/20) and the Cantina blog (2026-03-25);
   patch version 2.1.53 (GHSA) vs 2.1.80+ in a Snyk aggregation — cite GHSA/NVD with a footnote.
2. CVE-2025-53773 example key: Rehberger `chat.tools.autoApprove` vs Persistent Security's
   simplified `github.copilot.agent.autoApproveCommands` — cite Rehberger as primary.
3. CVE-2025-54135/54136, 62222, 55012, 61260, 59944, 2026-21852: secondary summaries only;
   individual NVD records to be checked before submission.
4. VS Code PR #353948: snippet only; read the PR before submission.
5. Korean regulation quotes are from the consolidated 2026-07-15 text and summaries; the
   Financial Security Institute guide PDF was not read in full — re-check article numbers and
   wording against the original before submission.
6. Prior-art descriptions are based on abstracts/introductions only; use "to our knowledge" with
   caution until full-text reading.
7. Harness semantics are modelled from the 2026-12-26 documentation snapshot; the exact mode
   enumeration and alias mapping in `narrowgate.lattice.MODE_CHAIN` / `narrowgate.merge.MODE_ALIASES`
   are explicit modelling assumptions (Phase 1 parses them from the snapshot).

---

## 11. Formal mapping

| Threat-model element | Formal object | Implementation (Phase 0) |
|---|---|---|
| Baseline `p` | `Authority` element | `narrowgate.lattice.Authority` |
| Repository layer `w` | `LayerClaims` projection | `narrowgate.merge.project_config` |
| Effective authority | `eff(p, w)` | `narrowgate.merge.effective_authority` |
| Parser ambiguity | `A_must(p, c)` | `narrowgate.parsers.must.must_parse` |
| Import gate | `Admit / Rewrite / Reject` | `narrowgate.gate.admission.admit_document` |
| Content-bound approval | digest + cap + signature | `narrowgate.attest.manifest`, `narrowgate.gate.runtime.read_verified` |
| Rules | R1–R9 | `narrowgate.gate.rules` |

See [`docs/FORMAL_MODEL.md`](FORMAL_MODEL.md) for definitions, theorems and proof sketches.
