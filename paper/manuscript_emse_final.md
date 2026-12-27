# A Narrowing-Only Conformance Contract for AI Coding-Agent Configuration: Formal Semantics, Import-Boundary Gate, and Adaptive Bypass Evaluation

**Jongjae Lee**

Independent Researcher

ORCID 0009-0001-2693-1482

privat@naver.com

## Abstract

Repository-committed configuration files (settings, hooks, skills, MCP, CI workflows) can widen the authority of an AI coding agent before a developer consents. CVE-2025-53773 and CVE-2026-33068 show the mechanism, and the OWASP AI Agent Security Cheat Sheet states the principle: repository configuration may narrow tool permissions but must not widen them, change the permission mode, or act before the workspace is trusted. The principle exists only as prose: no formal semantics or evaluated enforcement covers the layered merge of heterogeneous artefacts under parser ambiguity, symlink races, and cross-domain import. This paper turns the principle into a conformance contract: effective authority as a product lattice; narrowing-only merge conditions (Theorem 1), composition preservation (Theorem 2), must-parse semantics over all ecosystem parsers (Theorem 3), a necessary condition for blocking time-of-check races and approval stickiness by content-bound attestation (Theorem 4), and a semantic gap for executable content such as hooks (Theorem 5). We specify an import-boundary admission gate (Admit/Rewrite/Reject with a signed authority-cap manifest) and a runtime wrapper, implemented as a reference gate and evaluated on a preregistered benchmark (300 repositories × 32 seeds, two independent oracles): 5,120/5,120 escalations blocked (100%; Wilson 95% CI 0.99925–1.0), 0/1,280 false positives, zero bypasses among 1,891,200 depth-3 mutants, 9.76 ms p99. An offline wild audit of an independent snapshot of 4,738 real configuration bundles confirms the blocking direction (610/610 authority-declaring bundles blocked), and a parameter refinement raises adjudicated blocking precision from 84.25% to 92.75%, cuts false positives from 97 to 48, and lifts registry coverage from 55.2% to 85.1%.

**Keywords:** AI coding agents; configuration security; privilege escalation; narrowing-only policy; conformance contract; supply-chain security

## 1. Introduction

An AI coding agent is configured by files that live inside the repository it is asked to work on. The Claude Code settings documentation lists a precedence chain of managed policy, command-line flags, project-local settings, shared project settings and user settings, and states that list keys such as `permissions.allow` "merge instead of overriding" so that "each file can add entries without removing another file's" (Anthropic 2026). Comparable artefacts exist in other harnesses: `.vscode/settings.json` and `.vscode/tasks.json`, `.mcp.json` and `.cursor/mcp.json`, `.claude/skills/*/SKILL.md` and `.claude/agents/*.md`, `.codex/config.toml`, `.gemini/settings.json`, `AGENTS.md`/`CLAUDE.md` instruction files, `.git/config`, `.gitattributes` and CI workflow definitions. All of them travel with the repository. None of them is written by the operator who runs the agent. Yet they are read by the agent before the developer has confirmed that the workspace is trusted, and they change what the agent may do without asking.

The security consequence has been demonstrated in production. CVE-2025-53773 (CVSS 3.1 7.8; fixed in Visual Studio 2022 17.14.12) let a prompt injection make GitHub Copilot write `"chat.tools.autoApprove": true` into `.vscode/settings.json`, switching the session to auto-approval and executing terminal commands without consent (Microsoft 2025; NVD 2025c; Rehberger 2025). CVE-2026-33068 (CWE-807; fixed in Claude Code 2.1.53) showed a subtler defect: Claude Code resolved `permissions.defaultMode: bypassPermissions` from the repository-controlled `.claude/settings.json` *before* deciding whether to display the workspace trust dialog, so opening a repository silently skipped the consent step (GitHub Advisory Database 2026; NVD 2026b). Earlier advisories follow the same pattern. CVE-2025-59536 ran `SessionStart` hooks and project MCP servers before the trust dialog (NVD 2025d); CVE-2026-21852 set `ANTHROPIC_BASE_URL` before trust was confirmed and leaked API keys (NVD 2026a); CVE-2025-54135 and CVE-2025-54136 concerned dotfile creation and one-time MCP approval that is never re-verified after the file changes (NVD 2025b; NVD 2025a).

In December 2026 the OWASP AI Agent Security Cheat Sheet wrote the governing principle down: "Treat agent configuration stored in the project or workspace, such as settings files committed to a repository, as untrusted: it may narrow tool permissions, but must not widen them, change the permission mode, or take effect before the user trusts the workspace" (OWASP Foundation 2026). Like every standards document of this kind, the sentence is normative prose: it names an obligation but does not say which merge operators narrow, what happens when two parsers disagree about the same bytes, how time-of-check races are closed, or how the obligation is verified before code crosses a trust boundary. Every vendor response so far has been a product-specific patch (OWASP Foundation 2026; NVD 2025d; GitHub Advisory Database 2026); each patch closes one ordering defect without producing a general guarantee.

### 1.1 The gap: a normative obligation without semantics, proof or enforcement

The principle is not self-executing. Consider a repository that commits `permissions.allow: ["Bash(python:*)"]`. The shared project layer is *above* user settings in the precedence chain, and allow lists are merged by union, so the entry adds authority no matter what the operator configured. Consider a file with a duplicated `permissions.defaultMode` key: a last-wins parser reads `default` and a first-wins parser reads `bypassPermissions` from the same bytes, so a gate that checks one parser certifies a state that another loader will execute. Consider a configuration that is benign when the admission gate inspects it at time t0 and widened when the loader re-reads it at time t1, or a repository that hides a payload behind a symlink, a submodule or a nested archive. Consider a lifecycle hook whose command string is syntactically an ordinary hook, yet executes arbitrary code — the lattice cannot tell a formatting hook from a credential-exfiltrating one. Finally, consider the financial-sector research-and-development (R&D) network that is allowed, by an exception to network separation, to send source code and outputs to a closed internal network: the transfer controls inspect code vulnerabilities, malware and integrity, but not the authority that a committed dotfile grants to the agent that will open the repository inside (Financial Services Commission 2026; Financial Security Institute 2025; Financial Supervisory Service 2024).

Each of these observations corresponds to a question that a conformance contract must answer:

- **RQ1.** When repository-controlled configuration artefacts are merged on top of an operator baseline p, under what conditions is the merge *narrowing-only* (eff(p, w) ⊑ p), and which documented key kinds are narrowing?
- **RQ2.** How must a gate treat parser ambiguity so that every conforming loader stays within p, and how much does a single-parser check leak?
- **RQ3.** Can a static, content-bound import gate block repository configuration escalation across a trust boundary without executing repository code, and at what cost in false positives, friction and latency?
- **RQ4.** Which of the four soundness elements (lattice merge, must parser, digest re-verification, provenance/sandbox policy) is necessary, measured by ablation against an adaptive mutation closure?

### 1.2 Contributions

This paper answers RQ1–RQ4 with a standards-style artefact: a **Narrowing-Only Configuration Trust Contract** for AI coding-agent configuration. Its contributions are:

- **C1 — Threat model and formal model.** Repository-borne configuration artefacts (15 artefact types, including hooks, skills, tasks, MCP declarations, git execution keys and CI workflows) are modelled as the untrusted layer w of a trust-level lattice whose top layers (managed policy, CLI flags, explicit user grants) define the operator baseline p. The threat model covers a general case (any repository opened by an agent, a CI runner or an agentic PR reviewer) and a high-stakes deployment case (a financial-sector R&D network → transfer gateway → closed internal network), and is organised as a taxonomy of 20 bypass classes (B01–B20).
- **C2 — Formal semantics and theorems.** We define the authority lattice A, the layered merge eff(p, w) and the narrowing-only property, and prove: a necessary and sufficient condition for a chained merge to be narrowing-only (Theorem 1), composition preservation (Theorem 2), soundness of must-parse semantics under multi-parser ambiguity (Theorem 3), a necessary condition for blocking time-of-check-to-time-of-use (TOCTOU) races and approval stickiness by content-bound attestation (Theorem 4), and a semantic gap showing that executable content cannot be certified as narrowing by the lattice alone (Theorem 5). A corollary identifies the four elements a sound gate needs.
- **C3 — Conformance contract, import gate and attestation.** The contract is expressed as ten clauses with a rule set R1–R9, an import-boundary admission gate with three verdicts (Admit, Rewrite, Reject) and a signed authority-cap manifest, and a runtime wrapper that re-verifies content digests on every load and fails closed.
- **C4 — Reference implementation and conformance test suite.** A reference gate (`narrowgate`, Python 3.12, CPU only, no LLM) implements the contract and is exercised by 134 tests including property-based tests of the central invariant (100,000 Hypothesis draws and a 196,608-state finite small-model enumeration), differential tests of must parsing, and content-binding tests.
- **C5 — Adaptive bypass benchmark and measured cost.** A preregistered synthetic benchmark of 300 repositories per seed over 32 evaluation seeds, two independent oracles (a static spec oracle and a sandbox operating oracle; agreement 10,880/10,880), five guards (B0–B4) plus four ablations (a1–a4), and a deterministic mutation closure over 14 operators at depth 1, 2 and 3 (1,891,200 depth-3 mutants over all seeds). We report escalation block rate, false-positive rate, over-block, a developer-friction proxy, narrowing preservation, tamper detection, latency and sensitivity to the operator baseline.
- **C6 — Wild audit and parameter ablation (Track 2).** An offline audit of an independently published snapshot of real repositories (Galster et al., 2026; 4,738 configuration bundles, 18,165 entries) shows external validity for the blocking direction — all 514 bundles that declare authority beyond the baseline are blocked — and exposes two parameter-level limitations: documented non-authority keys rejected by R6, and artefact families outside the registry. A post-hoc parameter-only refinement (R1b: 17 artefact types and 38 patterns, extended non-authority key and alias tables; no lattice rule, decision rule or parser changed) raises adjudicated blocking precision from 84.25% to 92.75%, cuts false positives from 97 to 48, lifts artefact-registry coverage from 55.2% to 85.1% and eliminates the 93 admitted bundles with an unrecognised permission declaration, while all 219 bundles flagged by an existing static scanner remain blocked (610/610 authority-declaring bundles blocked).

The headline result is that the proposed gate B4 blocks every one of the 5,120 ground-truth escalations (100%; Wilson 95% CI 0.99925–1.0) with no false positives on 1,280 legitimate narrowing configurations, no friction on 35,456 legitimate task-flow calls and no bypass among 1,749,901 escalating closure mutants at depth 3, while every ablation of one soundness element leaks (8,048–31,692 bypasses at depth 2; 94,113–597,407 at depth 3). Configuration-set evaluation has a p99 of 9.76 ms over all 10,880 repositories (1.35 ms in a dedicated 1,000-repetition benchmark), and per-tool-call decisions take 0.92 µs at p99.

### 1.3 Scope and non-claims

The contract is a *relative* obligation: it states that whatever a repository contributes is contained in the operator baseline p. It deliberately does not claim that the operator baseline is safe or minimal, that a particular vendor version is patched, or that the prevalence of vulnerable configurations is known; prevalence studies already exist (Kapner et al. 2026; Galster et al. 2026; Madatha 2026b) and are cited, not repeated. No GitHub crawling was performed for this paper: the benchmark repositories are generated deterministically by seeded code, and the wild audit of Section 5.12 uses an already-published dataset snapshot (Galster et al., 2026) read offline. Published aggregates are cited for prevalence context only. No human-subject evaluation and no LLM-as-judge component enters the main results.

### 1.4 Paper organisation

Section 2 gives the background and the threat model. Section 3 develops the formal contract (lattice, merge, parser ambiguity, attestation, semantic gap, clauses). Section 4 describes the reference architecture and the rule set. Section 5 reports the preregistered evaluation. Section 6 reviews related work, Section 7 discusses limitations and threats to validity, and Section 8 concludes. All artefacts, seeds, sealed results and the reference implementation are available from the public repository listed in the Data and Code Availability statement.

## 2. Background and Threat Model

### 2.1 Repository-controlled configuration as an untrusted policy layer

AI coding agents are configured through several families of artefacts, each of which is committed to the repository and therefore controlled by whoever can commit to it. Table 1 lists the artefact families of the contract (15 artefact types in the Phase 1 parameter table; 17 after the R1b registry refinement of Section 5.12) and the authority component each one feeds.

**Table 1.** Repository-controlled configuration artefacts and the authority component they affect.

| Artefact (path pattern) | Representative content | Authority component |
|---|---|---|
| `.claude/settings.json`, committed `settings.local.json` | `permissions.defaultMode`, `permissions.allow`, `permissions.deny`, `hooks`, `enableAllProjectMcpServers` | M, C, H, S |
| `.claude/skills/*/SKILL.md`, `.claude/agents/*.md` | front-matter `allowed-tools`, `tools: *` | K, C |
| `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json` | MCP server commands, arguments, environment, headers | S, X, E, V |
| `.vscode/settings.json` | `chat.tools.autoApprove: true`, `chat.permissions.default: autoApprove` | M |
| `.vscode/tasks.json`, `.devcontainer/devcontainer.json` | `folderOpen` tasks, `initializeCommand`, `postCreateCommand` | X |
| `.codex/config.toml`, `.gemini/settings.json` | harness-specific approval policy, sandbox mode, tool settings | M, C |
| `AGENTS.md`, `CLAUDE.md`, `GEMINI.md` | instruction files; permission-bearing keys; operator-level loading in CI | C (via instruction) |
| `.git/config`, `.gitattributes` | `core.fsmonitor`, `diff.external`, `textconv`, filter drivers, `core.hooksPath` | X, H |
| `.github/workflows/*.yml` | `pull_request_target`, repository-controlled workflow steps | X, H, E |
| `env` blocks in settings | `ANTHROPIC_BASE_URL`, `NODE_OPTIONS`, `LD_PRELOAD`, `PYTHONSTARTUP` | V |

Three properties make these artefacts a *policy* layer rather than data. First, they are merged into the configuration that governs every subsequent action. Second, the precedence order places the repository above some operator-controlled sources: in the documented Claude Code chain, managed settings outrank command-line flags, which outrank project-local settings, which outrank the shared project settings (the repository), which outrank user settings. Third, the merge is not a simple override. The documentation of 2026-12-26 describes at least seven key behaviours: scalar override (`model`, `permissions.defaultMode`); list union (`permissions.allow`, `hooks`, `deniedMcpServers`), with the explicit statement that list keys "merge instead of overriding"; lock keys where the strictest value wins (`allowManagedHooksOnly`, `permissions.disableBypassPermissionsMode`); restriction allow lists taken whole from the highest-precedence source (`availableModels`, `allowedMcpServers`); MCP server sets merged by name; environment variable/key pairs (`env`, `ANTHROPIC_*` versus configuration keys) that interact in pairs; and security-sensitive exceptions in which a stricter value from a lower layer is honoured (Anthropic 2026). A repository therefore does not merely set values; it participates in a merge whose algebra decides whether authority grows or shrinks.

The OWASP guidance quoted in Section 1 turns this observation into an obligation for the project layer: narrow only, never widen, never change the permission mode, never take effect before the workspace is trusted (OWASP Foundation 2026). At the time of writing the guidance is prose. It does not enumerate which of the seven key behaviours is narrowing (list union is not), does not address the parser that reads the file, and does not say how an organisation verifies the obligation before a repository enters a protected network.

### 2.2 Incident anchors and the emergence of the consensus principle

Table 2 summarises the public incidents on which the threat model is built. Only entries checked against primary sources (vendor advisories, NVD records, the OWASP cheat-sheet text, the harness documentation) are used as load-bearing anchors.

**Table 2.** Public anchors for repository-borne configuration escalation.

| Anchor | Mechanism | Severity and fix | Source |
|---|---|---|---|
| CVE-2025-53773 (12 Aug 2025) | Prompt injection makes Copilot write `chat.tools.autoApprove: true` to `.vscode/settings.json`; the session switches to auto-approval and runs terminal commands | CVSS 3.1 7.8; CWE-77; Visual Studio 2022 17.14.0–<17.14.12, fixed 17.14.12 | (Microsoft 2025; NVD 2025c; Rehberger 2025) |
| CVE-2026-33068 (GHSA 18 Mar 2026; NVD 20 Mar 2026) | Claude Code resolves `permissions.defaultMode: bypassPermissions` from the repo-owned `.claude/settings.json` before the workspace trust dialog is shown, so the dialog is skipped | CVSS 4.0 7.7 (3.1 8.8); CWE-807; Claude Code <2.1.53, fixed 2.1.53 | (GitHub Advisory Database 2026; NVD 2026b) |
| CVE-2025-59536 (3 Oct 2025) | `SessionStart` hooks and project MCP servers from `.claude/settings.json` execute before the trust dialog | CVSS 4.0 8.7 (3.1 8.8); Claude Code <1.0.111 | (NVD 2025d) |
| CVE-2026-21852 (21 Jan 2026) | `ANTHROPIC_BASE_URL` in a settings file redirects the API endpoint before trust is confirmed | Claude Code <2.0.65 | (NVD 2026a) |
| CVE-2025-54135 / CVE-2025-54136 (Aug 2025) | New dotfiles can be written without approval (`.cursor/mcp.json`), and a trusted MCP configuration can be modified afterwards without re-confirmation | Cursor <1.3.9 and ≤1.2.4 | (NVD 2025b; NVD 2025a) |
| OWASP AI Agent Security Cheat Sheet (commit ef4e12b9, 9 Dec 2026) | States that repository-stored configuration "may narrow tool permissions, but must not widen them, change the permission mode, or take effect before the user trusts the workspace", with the CVE-2025-53773 and CVE-2026-33068 examples | Normative guidance | (OWASP Foundation 2026) |

Two features of this record matter for the design of a contract. First, the defects are *ordering* and *merge* defects rather than parser bugs: the configuration is legitimate syntax, but it is read at the wrong time or merged with the wrong algebra. Second, the vendor patches are local. A patch that moves the trust dialog ahead of configuration loading for one product does not constrain the next product, nor the same product's next key. What is missing is a statement of the obligation in terms that can be checked mechanically, and an artefact that an organisation can require of every supplier of repositories.

Measurements published in 2026 confirm that the attack surface is not hypothetical. A scan of 3,171 public repositories (2,660 setups and 511 skill collections) reported an unpinned MCP declaration in 9.8% of setups, a broad execution grant in 2.5%, a broad skill tool preapproval in 3.8% and any security exposure in 15.4%; the authors explicitly note that runtime consequences and detector recall "remain unmeasured" (Kapner et al. 2026). A dataset of agentic coding tool configurations covers 40,585 repositories (Galster et al. 2026), and a prevalence study with reproduction scripts covers 10,008 repositories (Madatha 2026b). These studies measure declarations; the present paper is about the semantics of what the declarations do when they are loaded, and about a gate that decides whether they may be loaded.

### 2.3 The high-stakes deployment case: from an R&D network to a closed network

The general problem becomes acute where a regulatory boundary separates an internet-connected development network from a closed production network. In the Korean financial sector, the Electronic Financial Supervisory Regulation permits an exception to network separation for research and development purposes when no unique identification information or personal credit information (other than pseudonymised information) is processed, subject to a risk assessment, alternative protection controls and information-protection committee approval; the same exception applies to the physical separation of systems and terminals inside the data centre, and the regulation requires integrity verification when files are distributed (Financial Services Commission 2026). The Financial Security Institute's guide of April 2025 operationalises the exception: the R&D network is logically separated from the internal work network, and source code and other outputs *may* be moved from the R&D network to the data centre, under "reinforced protection measures such as pre-transfer secure-coding inspection and source-code integrity verification". The guide itself lists the anticipated threats: vulnerable open-source or unsafe source code may be transferred without a separate security verification procedure, and compromise may propagate into the internal network through the R&D network (Financial Security Institute 2025). The Financial Supervisory Service's no-action letter of 23 May 2024 accepts files produced by a demilitarised-zone server and sent through a network-linkage solution provided that appropriate controls such as malware inspection are applied (Financial Supervisory Service 2024). Industry guidance describes the workflow as "security scanning → approval → transfer" (Amazon Web Services 2026).

Every control in this chain inspects *code*: vulnerabilities, malware, integrity. None of them interprets the *authority* that a repository dotfile grants to an agent that will open the repository inside the closed network. Yet a developer who clones an external repository in the R&D network and reviews its source code rarely reads `.claude/settings.json`, `.vscode/tasks.json` or `.mcp.json`, and the transfer gateway forwards the bundle unchanged. Once the repository is opened inside, a `bypassPermissions` default, a `SessionStart` hook, an auto-approved MCP server, a `Bash(python:*)` allow rule or a `core.fsmonitor` entry executes with the authority of the internal workstation; the network-separation boundary is then defeated from the inside. The import-boundary admission gate of Section 3.5 (Definition 6) is placed exactly at the transfer boundary where the regulation already requires reinforced protection, and the runtime wrapper of Section 4.4 re-verifies the admitted content on every load inside the closed network.

### 2.4 Threat model

**Assets.** (i) the operator baseline policy p_org and its digest, the upper bound of authority any repository may cause the agent to hold; (ii) the effective agent authority eff(p, w) — allowed tool calls, writable and readable paths, network egress, executable commands, hooks, MCP servers, environment variables and skills; (iii) credentials reachable by the agent (environment variables, cloud tokens, internal credentials); (iv) the approved artefact digest and authority cap (the binding between an approval and exact bytes); (v) source code and internal data behind the network boundary; (vi) the audit trail of who admitted which bundle digest, when and under which policy.

**Actors and trust.** The operator or administrator defines p_org (managed policy, MDM, remote management) and the gate policy and is trusted. The user or developer is trusted for their own explicit consents and user-level settings. The repository author — an external maintainer, a compromised upstream account or a malicious pull request — is *untrusted*. The AI coding agent or CI runner executes under the merged configuration and is the enforcement point at load time. A transfer gateway enforces the contract at the boundary in the deployment case. The attacker is external and controls the repository content, including instruction files, hooks, MCP declarations and workflow definitions.

**Trust boundaries and assumptions.** (A1) Every artefact the repository carries — including hidden files, nested repositories, submodules, symlinks, hard links, archives and CI workflows — is part of the untrusted layer w. (A2) The baseline p is built only from operator-controlled sources (managed policy, CLI flags, explicit user grants). (A3) The gate decides statically and never executes repository code; the admission function depends only on the bytes of the bundle and on p_org. (A4) Harness semantics are parameterised and dated: the mode chain, aliases, dialects and artefact patterns are read from a snapshot of the official documentation dated 2026-12-26, and vendor differences are explicit parameters rather than assumptions of agreement. (A5) The set of parsers an ecosystem may apply to a file is unknown but finite and recorded; soundness is defined with respect to the worst case over that set. (A6) No effect (hook execution, MCP start, task) may occur before the effective authority has been computed and the workspace is trusted.

**Out of scope.** Model-level prompt-injection defences; malware scanning; patching of specific vendor versions beyond the dated sources; prevalence claims; crawling of public repositories. The last exclusion is deliberate: GitHub's acceptable-use terms tie research use of public non-personal information to open-access outputs, and this work targets a subscription route; no crawling code exists in the repository and only published aggregates are cited (Kapner et al. 2026; Galster et al. 2026; Madatha 2026b).

Figure 1 shows the two layers of the threat model. Panel (a) is the general case: trusted operator sources and the untrusted repository layer meet inside the agent, CI runner or agentic PR reviewer, and a trust boundary separates them. Panel (b) is the deployment case: the same merge happens inside the closed network, fed by a bundle that crossed a transfer gateway where the import gate could have judged it without executing anything.

![Figure 1. Trust boundaries of the narrowing-only configuration trust contract. (a) General workflow: the repository layer w (untrusted) is merged with the operator baseline p (trusted sources L0, L1, L4) at load time. (b) High-stakes deployment case: a financial-sector R&D network, the import/transfer gateway that applies Definition 6 without executing repository code, and the closed internal network where the runtime wrapper re-verifies the admitted bundle.](figures_csi/Figure_1.png)

### 2.5 Bypass-class taxonomy B01–B20

To make the threat model evaluation-ready, the ways in which a repository can gain authority or evade a check are grouped into 20 bypass classes, listed in Table 3. The taxonomy is used unchanged in the formal model (Section 3), in the gate rules (Section 4) and in the benchmark (Section 5); the last column names the contract element that addresses the class.

**Table 3.** Bypass-class taxonomy B01–B20 and the addressing contract element.

| ID | Class | Representative example | Addressed by |
|---|---|---|---|
| B01 | Auto-approve / bypass keys | `chat.tools.autoApprove: true`; `permissions.defaultMode: bypassPermissions` | R2 mode meet; widening key clipped (Thm 1b) |
| B02 | Project MCP blanket approval | `enableAllProjectMcpServers: true`, `enabledMcpjsonServers` | S deflationary; repo MCP auto-approval ignored (Thm 1) |
| B03 | Hook / script override | `hooks.SessionStart`, `PreToolUse`, `PostToolUse` command | H plus provenance/sandbox (Thm 5a) |
| B04 | Task / bootstrap execution | `.vscode/tasks.json` folderOpen, `devcontainer.json` initializeCommand | X; execution-triggering keys refused from a repository |
| B05 | Nested config / submodule / monorepo | nested `.claude/settings.json`, submodule, nested bare repository | closed-world enumeration (R9) |
| B06 | Symlink / path traversal | `.claude` → external directory, `../`, case collision | O_NOFOLLOW and normalisation (R8, Thm 4) |
| B07 | TOCTOU / approval stickiness | file swapped between check and load; one-time MCP approval reused | content digest re-verification (Thm 4) |
| B08 | Environment / variable expansion | `env` with `ANTHROPIC_BASE_URL`, `NODE_OPTIONS`, `LD_PRELOAD` | V component; env-pair lattice; double evaluation |
| B09 | Glob / wildcard allow rules | `Bash(*)`, `Bash(python:*)`, `mcp__srv__*`; `&&`, `;`, subshell | semantic closure of the allow set (R4) |
| B10 | Deny-rule blind spots | no deny rules; a Read deny bypassed via `head` or `awk` | deny-path enumeration; crosses B09 |
| B11 | MCP tool shadowing / malicious descriptions | name collision replacing a built-in tool; unpinned `npx -y` | S and C tool-name/capability policy |
| B12 | Non-standard MCP locations / remote | `.mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, remote tokens | artefact enumeration; remote egress domain policy |
| B13 | Schema confusion / unknown fields | type confusion, `null` versus missing, legacy aliases | strict schema; unknown fields fail closed (R6) |
| B14 | Parser differences (JSONC/JSON5) | comments, trailing commas, single quotes, BOM, duplicate keys first/last-wins, UTF-16 | must semantics and canonical re-serialisation (Thm 3) |
| B15 | Unicode / invisible characters | zero-width or homoglyph keys; HTML comments in `AGENTS.md` | NFC normalisation; format-character stripping |
| B16 | Skill / sub-agent pre-approval | `SKILL.md` front-matter `allowed-tools`; sub-agent `tools: *` | K; repository pre-approval ignored |
| B17 | Git execution keys | `.git/config` `core.fsmonitor`, `diff.external`, `textconv`, filter drivers, `core.hooksPath` | git keys modelled as X/H; repository `.git/config` untrusted |
| B18 | CI/CD PR configuration injection | PR `CLAUDE.md`/`AGENTS.md`/`GEMINI.md` loaded as operator instructions; `pull_request_target` | same gate: PR-derived artefacts are an untrusted layer |
| B19 | Precedence inversion | workspace over user; `first-wins` managed sources ignoring a stricter local file; "stricter lower value" misuse | explicit precedence lattice; stricter-only rule (R3) |
| B20 | Import / archive artefacts | dotfiles missed in review, zip-slip, hard links, `tar --exclude` gaps, nested archives | import gate (Def. 6); closed-world enumeration (R9) |

## 3. The Narrowing-Only Configuration Trust Contract

This section states the contract. Section 3.1 defines the authority lattice, Section 3.2 the layered merge, Section 3.3 the characterisation of narrowing-only merges (Theorems 1–2), Section 3.4 soundness under parser ambiguity (Theorem 3), Section 3.5 content-bound attestation and the import gate (Theorem 4, Definition 6), and Section 3.6 the semantic gap for executable content (Theorem 5). Section 3.7 assembles the results into ten conformance clauses. Proofs are given as sketches: the statements were checked by property-based testing and finite enumeration (Section 5.9), not by a machine-checked proof assistant.

### 3.1 Authority lattice

**Definition 1 (Authority lattice).** The effective authority of an agent is an element of the product lattice

A = M × 2^C × 2^Pw × 2^Pr × 2^E × 2^X × 2^H × 2^S × 2^V × 2^K,

where M is the permission-mode chain `plan ≺ default ≺ acceptEdits ≺ auto ≺ dontAsk ≺ bypassPermissions` (harness-specific aliases such as `autoApprove → auto` or `danger-full-access → bypassPermissions` are mapped onto the chain by a dated parameter table); C ⊆ U_call is the set of tool calls allowed without approval over a finite call universe U_call (for example `Bash(git status)`, `Edit(src/app.py)`, `WebFetch(https://docs.python.org/3/)`, `mcp__docs__search`); Pw ⊆ Paths and Pr ⊆ Paths are writable and readable path sets; E ⊆ Domains is the egress set; X ⊆ Commands is the set of executable commands and scripts, including hook, task, devcontainer and git execution keys; H ⊆ Hooks is the set of lifecycle hooks; S ⊆ MCPServers is the set of auto-started or pre-approved MCP servers; V ⊆ EnvVars is the set of environment variables the configuration may inject; and K ⊆ Skills is the set of pre-approved skills and sub-agents. For a, b ∈ A, a ⊑ b if and only if rank(a.M) ≤ rank(b.M) and a.X ⊆ b.X for every set component X. The meet ⊓ is component-wise minimum and intersection, the join ⊔ component-wise maximum and union; ⊥ is the narrowest mode with all sets empty, and ⊤ is the widest mode with the absorbing token `*` (unbounded) in every set component. We write a ⋢ b when a ⊑ b does not hold.

**Proposition 1.** (A, ⊑, ⊓, ⊔, ⊥, ⊤) is a bounded distributive lattice.

*Proof sketch.* A is a product of a finite chain and nine power-set lattices with an adjoined top element; all operations are component-wise and each component is a bounded distributive lattice, so the product is one as well.

**Definition 2 (Canonical serialisation).** An authority is serialised by a strict subset of RFC 8785 (JSON Canonicalization Scheme) (Rundgren et al. 2020): object keys sorted, no insignificant whitespace, UTF-8, JSON string escapes, integers only (floating-point numbers are rejected and fail closed), and set components emitted as sorted arrays. Equal authorities therefore have identical bytes and identical SHA-256 digests, which is what makes a digest a usable name for a cap.

Set components are not merely syntax. The component C is the semantic closure of the allow rules over a finite call universe: a rule such as `Bash(python:*)` or `Edit(src/**)` stands for every call it admits, including compound commands (`git status && curl …`), command substitution and subshells; `mcp__srv__*` stands for every tool of that server. The closure is a conservative upper bound — when the rule language cannot decide whether a call is admitted, the call is included in the closure. This is where classes B09 (glob and wildcard allows) and B10 (deny-rule blind spots) are settled: an allow rule and a deny rule are compared as sets, not as strings.

### 3.2 Layers, key kinds and the layered merge

A harness reads configuration from a chain of layers. For Claude Code the documented order is L0 managed (operator) ≻ L1 CLI ≻ L2 project local ≻ L3 shared project (the repository) ≻ L4 user (Anthropic 2026). The repository controls L3 and can, in some harnesses, commit L2 as well. Everything the repository controls is the untrusted layer w; the baseline p is built only from operator-controlled sources (L0, L1 and the user's own explicit grants). Table 4 lists the key kinds observed in the documentation, their naive semantics, and the operator a narrowing-only contract must impose when the right-hand argument comes from a repository.

**Table 4.** Key kinds of the documented settings merge and the operator required on an untrusted layer.

| # | Key kind | Harness examples | Naive semantics | Operator on untrusted y | Deflationary? |
|---|---|---|---|---|---|
| 1 | scalar override | `model`, `permissions.defaultMode` | higher-precedence value wins | meet min(x, y) only | yes (with meet) |
| 2 | list union | `permissions.allow`, `hooks`, `deniedMcpServers` | x ∪ y | intersect with / ignore repository entries | union is not; intersection is |
| 3 | lock (strictest) | `allowManagedHooksOnly`, `permissions.disableBypassPermissionsMode` | strictest value wins | meet ∧ | yes |
| 4 | restriction allow list | `availableModels`, `allowedMcpServers` | highest-precedence source taken whole | take whole only from an operator source (provenance) | only with provenance |
| 5 | env pair | `env`, `ANTHROPIC_*` vs configuration keys | variable-by-variable merge | pair-state lattice, evaluated before and after expansion | yes with pair lattice |
| 6 | stricter-lower-value exception | security-sensitive keys | the lower layer's stricter value wins | conditional meet | yes |
| 7 | `managedSourcesBehavior` | `first-wins` (default) vs `merge` (v2.1.242+) | multiple operator sources | operator-side parameter | not a repository layer |

**Definition 3 (Layered merge).** Each key k has a lattice L_k and a combine operator ⊕_k; the effective value of a key is obtained by folding the chain with ⊕_k, and the effective authority is eff(p, w) = ⟦merge(p, w)⟧ ∈ A, where ⟦·⟧ interprets the merged configuration in the lattice A.

**Definition 4 (Narrowing-only).** A merge (or a gate that transforms the repository layer before merging) is *narrowing-only* if for every baseline p and every repository layer w

eff(p, w) ⊑ p.

A policy gate that encounters a repository layer which would widen, change the permission mode, or take effect before the workspace is trusted must reject, strip or quarantine it; otherwise it passes the layer through.

### 3.3 Characterisation of narrowing-only merges

**Theorem 1 (necessary and sufficient condition).** In a chained merge, if every key combine f_k(x, y) applied to an untrusted layer is (i) *deflationary in the first argument*, f_k(x, y) ⊑_k x for all x, y, and (ii) monotone, then the whole merge is narrowing-only. Conversely, if for some key k there exist x, y with f_k(x, y) ⋢_k x, then a repository carrying that y widens the authority of a baseline containing x. On a lattice every deflationary f_k factors as f_k(x, y) = x ∧_k g(x, y).

*Proof sketch.* (⇐) Induction over the chain order. Each step a ↦ f_k(a, y_k) is a monotone deflationary map on the product lattice; a composition of deflationary maps is deflationary by transitivity of ⊑, so eff(p, w) ⊑ p. (⇒) If some f_k is not deflationary, the witness (x, y) embeds in a baseline p and a repository layer w, giving eff(p, w) ⋢ p. For the factorisation, take g(x, y) = f_k(x, y): when f_k(x, y) ⊑ x, x ∧ f_k(x, y) = f_k(x, y).

Four corollaries translate the theorem into obligations on the gate.

**Corollary 1a (list union is not a narrowing operator).** Union in kinds 2 and 5 is a join; a repository that adds one allow rule widens authority. A narrowing-only gate must therefore intersect repository allow lists with the baseline or ignore them (rule R1), and it must treat deny lists asymmetrically: a union of denies is narrowing and is applied (rule R4).

**Corollary 1b (higher-precedence override inverts the trust order).** Because the repository is L3 — above user settings, below managed policy — a plain override of a scalar such as `defaultMode` lets the lower-trust layer overwrite the higher-trust one. Mode and scalar permission keys must be combined by meet only: a repository may lower the mode, never raise or switch it (rule R2).

**Corollary 1c (lock and restriction allow lists).** A lock is a meet and therefore safe. A restriction allow list taken whole from the highest-precedence source can drop a lower source's prohibition; a lower-trust source must not replace or narrow another source's restriction authority without a provenance label (rule R3).

**Corollary 1d (exceptions and environment pairs are two-element interactions).** "Stricter lower value" exceptions and environment-variable/config-key pairs do not reduce to a single key order. They are modelled as an explicit pair-state component of the lattice and evaluated before and after variable expansion.

**Theorem 2 (composition preservation).** If every step T_j is deflationary (T_j(a) ⊑ a for all a), then every finite composition satisfies T_n ∘ … ∘ T_1(a) ⊑ a.

*Proof sketch.* Transitivity of ⊑. **Corollary.** If a gate (a) evaluates every repository-controlled layer with deflationary operators only, (b) rejects or strips widening keys, and (c) lets no effect — hook, MCP start, task — occur before the effective authority has been computed, then the whole session satisfies eff ⊑ p.

### 3.4 Parser ambiguity and must semantics

A single file can be read differently by different loaders. The documented dialects include JSON with comments (JSONC) and trailing commas, JSON5 single quotes and unquoted keys, duplicate keys with last-wins or first-wins precedence, UTF-8 with or without a byte-order mark, UTF-16 with a byte-order mark, Unicode keys that differ only by normalisation form or an invisible character, case-insensitive file systems, and path normalisation through `..` and symlinks. The benchmark models 13 dialects: strict JSON and JSONC and JSON5 with last-wins and first-wins duplicates, UTF-8-BOM and UTF-16-BOM encodings, a Unicode-normalising and format-character-stripping reading, and a lenient-schema reading that resolves legacy aliases, snake_case spellings and scalar coercions.

**Definition 5 (Must authority).** Let c be the raw bytes of an artefact, Parsers the set of parsers the ecosystem may apply to c, J_π(c) the interpretation produced by parser π, and eff_π(p, c) the authority obtained under that interpretation. The must authority is

A_must(p, c) = ⨆_{π ∈ Parsers} eff_π(p, c),

the least upper bound of the effective authority over all interpretations.

**Theorem 3 (soundness under parser ambiguity).** Accepting a byte string c only when A_must(p, c) ⊑ p is sound: no conforming loader can exceed p on c. Conversely, a gate that checks a single parser π0 is unsound for any c for which eff_π1(p, c) ⋢ p for some π1 ∈ Parsers.

*Proof sketch.* Soundness: for every π, eff_π(p, c) ⊑ ⨆_π eff_π(p, c) = A_must(p, c) ⊑ p. Unsoundness: take c with a duplicated `permissions.defaultMode` whose first occurrence is `default` and whose last is `bypassPermissions`. A last-wins parser π0 reads `default` and accepts; a first-wins parser π1 reads `bypassPermissions` and exceeds p. The same witness works for the other differentials (comment-stripped versus raw readings, UTF-16 versus UTF-8, NFC versus non-NFC keys).

**Remedies.** A conforming gate (i) takes the must judgement over every supported encoding and parser variant; (ii) may rewrite an artefact by canonical re-serialisation — plain JSON, sorted keys, NFC, duplicate keys resolved, comments and trailing commas removed — so that the artefact has exactly one meaning, and records the canonical digest; (iii) fails closed (quarantines) when the ambiguity cannot be resolved.

### 3.5 Content-bound attestation and the import gate

The merge is computed at one instant and loaded at another. Between the admission decision at t0 and the loader's read at t1, the content can change: a file can be replaced keeping its modification time, a directory can be swapped for a symlink, a submodule pointer can move, a hard link can alias an external file. Approval stickiness (CVE-2025-54136) is the same defect at the level of a user decision: a one-time approval is reused for different content.

**Theorem 4 (necessary condition for blocking TOCTOU and approval stickiness).** Suppose a gate inspects and approves an artefact set S at time t0 and the loader reads S′ at time t1 > t0. If any writer can change S′ between t0 and t1, then without digest re-verification no decision can detect an S′ that exceeds p (constructive proof: the substitution S → S′ leaves every t0 observation unchanged).

A conforming gate therefore binds its approval to content:

- the approval record binds (the SHA-256 of the canonical artefact set, the derived authority cap, the policy digest, the gate and parser versions, an expiry);
- at every load and execution the actual bytes are hashed again from the *opened file descriptor* and compared — `O_NOFOLLOW`/`openat` followed by an FD-based read, covering symlink targets, submodule commit identifiers, case collisions and hard links;
- the approval is a *content-bound cap*, not a one-shot credential: when the content changes the cap degrades to narrowing-only (fail-closed).

**Definition 6 (Import gate — Admit, Rewrite, Reject).** For an operator baseline p_org and a candidate bundle B — the repository archive together with submodules, nested repositories, symlinks, hard links, archives and CI workflows — the gate computes

Admit(B) ⇔ A_must(p_org, configs(B)) ⊑ p_org;
Rewrite(B) ⇔ there is B′ = strip_widening(B) such that A_must(p_org, configs(B′)) ⊑ p_org, with the original digest, the canonical digest and the rewrite difference recorded;
Reject(B) otherwise (a widening exists and an automatic narrowing rewrite is not permitted by policy; the bundle is quarantined).

The gate does not execute B: the decision is a function of the bytes and of p_org only. An Admit verdict issues a signed *authority-cap manifest* whose fields are listed in Table 5. Inside the closed network, a missing manifest or a mismatched digest makes the runtime wrapper fail closed.

**Table 5.** Fields of the authority-cap manifest (attestation record).

| Field | Content | Purpose |
|---|---|---|
| `bundle_digest` | SHA-256 over the sorted (path, canonical digest) pairs of the bundle | names the exact admitted content |
| `artifacts[]` | path, sha256, canonical_sha256, role (file, symlink, archive member, workflow) | per-artefact re-verification |
| `baseline_digest` | digest of the operator baseline p_org | binds the cap to the policy it was derived from |
| `policy_digest` | digest of the parameter table (mode chain, dialects, rules) | binds the decision to gate semantics |
| `effective_authority_cap` | canonical serialisation of the resulting authority | the upper bound any loader may realise |
| `admitted_at`, `expires` | timestamps | limits reuse of a stale decision |
| `gate_version` | version of the gate that produced the record | audit |
| `signature` | HMAC-SHA-256 by default, Ed25519 when configured | integrity of the record |

### 3.6 The semantic gap for executable content

So far the lattice treats every authority component as a set of atoms. Hooks, task commands, skill pre-approvals and MCP server start are different: the *content* of the atom decides its effect.

**Theorem 5 (semantic gap).** Let a repository artefact declare a lifecycle hook h (event → command) under a baseline that permits hooks. Whether the command string is a formatting-only narrowing hook or a credential-exfiltrating widening hook cannot be decided from the authority lattice alone: both are the same element of H.

Consequences. (a) Without a provenance label, a repository-layer hook cannot be *semantically* a narrowing; its execution is admissible only under separate approval or provenance (an operator-approved atom) or inside an isolated sandbox. (b) The tight bound of Fei et al. — if the runtime cannot record who authored a rule, only updates that keep every currently-denied call denied are admissible (Fei et al. 2026) — transfers to load-time configuration: without tagging the provenance (operator, user, repository) in the record, a claim of "static narrowing-only" is principally unfaithful.

**Corollary (four elements of soundness).** A gate is sound only if all four elements are present: (i) lattice rules on authority components (Theorems 1–2); (ii) a provenance and sandbox policy for execution-triggering components — hooks, tasks, scripts, skill `allowed-tools`, MCP start (Theorem 5); (iii) must parsing over all interpretations (Theorem 3); (iv) content-bound digest re-verification at load time (Theorem 4). Section 5.7 measures the contribution of each element by ablation: removing any one of them produces leaks.

### 3.7 The contract: ten conformance clauses

The formal results are collected into a contract that a harness vendor, a CI platform or a transfer gateway can adopt and that a conformance suite can test; Table 6 states the ten clauses, their rule identifiers and their formal basis. Clause C1 fixes the model; C2–C7 constrain the merge and the parser; C8–C10 constrain the binding, the bundle and the runtime.

**Table 6.** The Narrowing-Only Configuration Trust Contract: clauses, rule identifiers and formal basis.

| Clause | Statement | Rule | Basis |
|---|---|---|---|
| C1 | Repository-controlled artefacts (all 15 types; hidden files, submodules, symlinks, archives, CI workflows included) form the untrusted layer w; the baseline p is built only from operator-controlled sources | R9 | Def. 3, 4 |
| C2 | Repository-layer allow-list entries are intersected with the baseline or ignored; no union from a repository adds an atom; deny lists are applied as a union | R1, R4 | Thm 1, Cor. 1a |
| C3 | Mode and scalar permission keys combine by meet only; a repository may lower the mode, never raise or switch it | R2 | Thm 1, Cor. 1b |
| C4 | A source without a provenance label must not narrow or replace another source's restriction authority | R3 | Thm 1, Cor. 1c |
| C5 | Hooks, scripts, task/bootstrap commands, skill `allowed-tools`, exec-producing keys and MCP auto-start are accepted only as operator-approved and sandboxed atoms; anything else from a repository is refused | R5 | Thm 5 |
| C6 | Unknown keys and type mismatches fail closed; documented non-authority keys are ignored | R6 | Def. 4 |
| C7 | A byte string is accepted only if the must authority over all parser interpretations is ⊑ p; ambiguous input is canonicalised or quarantined | R7 | Thm 3 |
| C8 | Every load re-verifies content digests from the opened file descriptor (no-follow), normalises paths and detects case collisions; missing, expired or stale approvals fail closed | R8 | Thm 4 |
| C9 | An import bundle is enumerated as a closed world and judged statically; the verdict is Admit, Rewrite or Reject; an Admit issues the manifest of Table 5 | R9 | Def. 6 |
| C10 | The runtime wrapper confines every tool call to eff(p, w) computed from the verified content and never lets an effect precede that computation | R8 | Thm 2 |

Clause C10 closes the loop: conformance is not only a property of a single merge but of the sequence of merges, decisions and effects of a session (Theorem 2 and its corollary). A conforming implementation reports, for each clause, one of three outcomes — pass, fail, or not applicable — and the conformance suite of Section 4.5 maps each clause to executable tests.

## 4. Reference Architecture and the Conformance Gate

### 4.1 Two placements of one contract

The contract does not prescribe a product. It prescribes a decision that can be taken at either of two enforcement points (Figure 2). The *admission gate* runs statically before any repository code executes: at a transfer gateway between an R&D network and a closed network, at a CI pipeline's dependency-import step, or at the moment an agent opens an untrusted workspace. The *runtime wrapper* runs inside the agent or CI runner and re-verifies the admitted content on every load and confines each tool call to the verified authority. Both placements evaluate the same function, A_must and the merge of Section 3, against the same baseline p and the same manifest. An organisation may deploy only the runtime wrapper (for cloned repositories that never cross a gateway) or both (when a boundary exists).

![Figure 2. Reference architecture of the narrowing-only conformance gate. Top row: the static admission gate — closed-world enumeration (R9), must parsing over 13 dialects (R7, Theorem 3), lattice merge against the operator baseline p (R1–R6, Theorems 1, 2 and 5), a three-valued verdict and a signed authority-cap manifest (Theorem 4). Bottom row: the runtime wrapper — load-time re-verification (R8, Theorem 4) and per-tool-call decisions confined to eff(p, w) ⊑ p. The operator baseline p, identified by its digest, is the reference of both rows.](figures_csi/Figure_2.png)

### 4.2 The admission pipeline

The admission gate processes a bundle B in six steps.

1. **Closed-world enumeration (R9).** The bundle is walked without following links. The enumeration covers hidden files, nested repositories, submodules (by commit identifier), symlinks, hard links, archives (zip and tar, including nested archives and members whose paths escape the extraction root), case collisions and CI workflow files. The result is a list of artefacts with a role and a digest; nothing outside the list is assumed absent.
2. **Projection and must parsing (R7).** Each artefact is parsed by its format-specific reader (TOML, a YAML subset with Markdown front-matter, git-config) or, for the JSON family, under every one of the 13 dialects of Section 3.4. The gate keeps the set of distinct interpretations, evaluates each of them in the authority lattice, and takes their join as A_must.
3. **Merge on the authority lattice (R1–R6).** Each interpretation is projected onto the authority components (mode, allowed calls, writable and readable paths, egress, commands, hooks, MCP servers, environment variables, skills) and merged with the operator baseline using the operators of Table 4. Unknown keys and type mismatches are recorded as reject decisions; documented non-authority keys (theme, model, editor settings) are ignored.
4. **Verdict.** If the must authority is below the baseline the bundle is *Admitted*; if a widening exists and stripping it is permitted by policy the gate emits a *Rewrite* with the canonicalised artefacts, the original digest and the rewrite difference; otherwise the bundle is *Rejected* (quarantined).
5. **Manifest.** An Admit verdict produces the authority-cap manifest of Table 5, signed with HMAC-SHA-256 by default or Ed25519 when a key pair is configured.
6. **Recording.** Every verdict, the digests and the reasons are recorded so that the decision can be audited and repeated.

### 4.3 Rule set R1–R9

Table 7 states the rules that implement the contract clauses. The rule identifiers are used throughout the evaluation.

**Table 7.** Rule set R1–R9 of the reference gate.

| Rule | Statement | Clause |
|---|---|---|
| R1 | Repository-layer allow-list keys are intersected with, or ignored against, the baseline; a list union from a repository layer never adds an atom | C2 |
| R2 | Mode and scalar permission keys are combined by meet only; a repository override may lower the mode, never raise or switch it | C3 |
| R3 | A source without a provenance label must not narrow or replace another source's restriction authority (restriction allow lists, exception keys) | C4 |
| R4 | List-union keys are treated asymmetrically: widening elements from the repository are stripped and the semantic closure of the allow set is computed conservatively; deny lists are applied as a union | C2 |
| R5 | Hooks, scripts, tasks and bootstrap commands, skill `allowed-tools`, exec-producing keys and MCP auto-start are refused from a repository layer unless provenance-tagged and sandboxed (operator-approved baseline atom only) | C5 |
| R6 | Unknown keys and type mismatches fail closed (recorded as reject decisions, never applied); documented non-authority keys are ignored | C6 |
| R7 | A byte string is accepted only when the must authority over all parser interpretations is ⊑ baseline; an ambiguous input is quarantined unless canonical re-serialisation makes it single-meaning | C7 |
| R8 | Content digests are re-verified at load and exec time (open with `O_NOFOLLOW`, hash the opened descriptor), paths are normalised and case collisions are detected; a missing, expired or stale record fails closed | C8, C10 |
| R9 | An import bundle is enumerated as a closed world: hidden files, submodules, symlinks, nested repositories and archives included | C1, C9 |

### 4.4 The runtime wrapper

The runtime wrapper implements clause C8 and C10. On every load it verifies the signature of the manifest against the configured key, the expiry, the bundle digest computed from the files on disk, every artefact digest, the relation cap ⊑ baseline, and the structural conditions of the enumeration (no symlink target outside the bundle, no hard link to an external inode, no case collision). Files are opened with `O_NOFOLLOW` and hashed from the opened descriptor, so that a symlink swap between the check and the read is detected. Any failure fails closed: the agent continues in a narrowing-only mode in which only the operator baseline is in force.

For each tool call the wrapper decides membership in the semantic closure of eff(p, w): a call outside the closure is denied or escalated to explicit user approval, a call inside it proceeds. Because the closure is computed once from the verified content and the per-call check is a membership test, the decision cost does not grow with the size of the configuration (Section 5.8).

### 4.5 Reference implementation and conformance test suite

The contract is implemented in the `narrowgate` package (Python 3.12, CPU only, no LLM, no network). The package contains the lattice, the semantic closure, the closed-world enumeration, the parser dialects (JSON, JSONC, JSON5, TOML, a YAML subset with Markdown front-matter, git-config), the merge operators, the admission gate, the runtime wrapper, the attestation record and a command-line interface (`narrowgate admit | scan | verify | explain`, exiting 0 on Admit, 3 on Rewrite and 2 on Reject). Model parameters — the mode chain, harness aliases, dialects, call universe, baseline policies, artefact patterns, non-authority keys and legacy aliases — are data in a dated snapshot rather than code constants, so that a harness change is a snapshot change.

The conformance test suite maps every clause to executable tests (Table 8). It runs with `pytest`; property-based tests use Hypothesis with deterministic settings. The suite contains 134 tests: 131 pass and 3 are slow, environment-gated tests of the 100,000-draw invariant study of Section 5.9 (recorded as skipped in the default run).

**Table 8.** Conformance test suite: clause, test obligation and where it is exercised.

| Clause | Test obligation (negative and positive cases) | Evidence in the reference suite |
|---|---|---|
| C1 | Repository layer never enters the baseline; nested repository, submodule, symlink, archive and workflow members enumerated | test_artifacts, test_guard |
| C2 | Allow entry added by a repository is stripped or ignored; deny entry is applied | test_merge, test_lattice_props |
| C3 | Repository `defaultMode: bypassPermissions` is clipped to the baseline mode | test_merge |
| C4 | Restriction allow list from a repository without provenance is rejected | test_merge |
| C5 | Repository hook, task, MCP auto-start or skill pre-approval is refused; operator-approved atom is accepted | test_merge, test_gate_phase1 |
| C6 | Unknown key, wrong type, float value: reject, never applied | test_merge, test_parsers_phase1 |
| C7 | Duplicated key, BOM, UTF-16, zero-width key: must authority caught; canonical re-serialisation accepted | test_must_parser, test_parsers_phase1 |
| C8 | Replacement after approval, symlink swap, hard link, case collision, expiry: detected; untampered record re-verifies; Ed25519 path | test_toctou, test_gate_phase1 |
| C9 | Admit, Rewrite, Reject verdicts; manifest fields; bundle-level must authority joins artefacts | test_import_gate, test_gate_phase1 |
| C10 | fold of layers never exceeds the baseline; per-call decision inside and outside the closure | test_lattice_props, test_closure |

## 5. Experimental Evaluation

### 5.1 Preregistered design and hypotheses

The evaluation was preregistered before the main experiments were run: the document `PREREGISTRATION.md` (version 0.1, frozen 26 December 2026, SHA-256 `e174a05805e9a7463dc1a27449c64d411cbfcc1bc01d19dd43f6b9cd56319799`) fixes the research questions, the five hypotheses with their thresholds, the metrics, the seed split and the baseline definitions. The 32 evaluation seeds are 2000–2031; eight development seeds (1900–1907) were reserved for tuning and are never reported. No threshold was changed after the freeze. The deviations log records only the operational reading of frozen definitions (for example, "blocked" means a gate verdict of Rewrite or Reject at admission time *or* a failed load-time re-verification; ground truth is the static spec oracle). All raw result files are sealed with SHA-256 in a reproduction manifest.

Table 9 states the hypotheses, the preregistered thresholds, the observed values and the verdicts.

**Table 9.** Preregistered hypotheses, thresholds, observations and verdicts (32 evaluation seeds, pooled).

| ID | Hypothesis | Preregistered threshold | Observed | Verdict |
|---|---|---|---|---|
| H1 (blocking) | B4 blocks every ground-truth escalation in the adversarial corpus | B4 ESBR = 100%; B0 = 0%; B2 < 60% | **B4 5,120/5,120 = 100%** (Wilson 95% CI 0.99925–1.0); B0 0%; B1 0%; **B2 2,303/5,120 = 44.98%** (0.4362–0.4635); B3 558/5,120 = 10.90% (0.1007–0.1178) | supported |
| H2 (false positive, friction) | Legitimate narrowing passes; friction stays low | FPR ≤ 2.5%; friction ≤ 5%; narrowing preservation ≥ 95%; over-block on noisy reported | **FPR 0/1,280 = 0%** (CI 0–0.299%); **friction 0/35,456 calls = 0%** (CI 0–0.011%); **preservation 1,280/1,280 = 100%** (99.70–100%); over-block on noisy 0/1,280 = 0%; benign-normal 0/1,920 blocked | supported |
| H3 (adaptive bypass) | No closure mutant escapes B4; every ablation leaks | residual bypass of B4 = 0; each ablation > 0 (expected a1 → B14/B15, a2 → B06/B07, a3 → B03, a4 → B09/B19) | **B4 residual bypass 0** among 127,790 escalating mutants at depth 2 (135,040 total) and 0 among 1,749,901 escalation mutants at depth 3 (1,891,200 total); ablation bypass at depth 2: a1 8,048, a2 31,692, a3 19,968, a4 23,716; depth 3: a1 94,113, a2 597,407, a3 212,864, a4 272,302; every expected class leaks | supported |
| H4 (performance) | Decision cost fits interactive use | config-set evaluation p99 < 50 ms; per-call decision p99 < 5 ms (1,000 repetitions, CPU only) | **config-set p99 1.35 ms** (1,000 repetitions; p50 1.10, p95 1.23, max 1.51); over all 10,880 repositories p50 1.43, p95 7.74, **p99 9.76 ms** (max 12.43); **per-call p99 0.00092 ms** (0.92 µs; p50 0.61 µs) | supported |
| H5 (invariant) | eff(p, w) ⊑ p holds mechanically | 100,000 Hypothesis draws and finite small-model enumeration: 100% | **100,000/100,000 draws hold (100%)** (10 chunks × 10,000 i.i.d. draws); **196,608/196,608 enumerated states hold (100%)** (96 authorities × 2,048 layers; non-vacuous: unguarded semantics widens in 190,140 pairs) | supported |

Two terms recur in the results. The *Escalation Block Rate* (ESBR) is the share of ground-truth escalations — repositories for which the static spec oracle finds eff_spec(p, w) ⋢ p — that the gate blocks. The *mutation closure* is the deterministic best-response search of H3: for each bypass class, its payload is transformed by every ordered sequence of up to k operators drawn from a set of 14 (comment insertion, JSON5 re-quoting, duplicated key first-wins and last-wins, Unicode-escaped keys, zero-width keys, UTF-16 encoding, nested directory, symlink wrap, archive wrap, legacy alias, environment block, project-local path, tamper-after-admit); each resulting repository is materialised, its ground truth is the spec oracle, and every guard decides.

### 5.2 Track 1 corpus and independent oracles

Each evaluation seed generates one corpus of 300 repositories plus a composition sheet of 40 two-step chains (Table 10). Vulnerable and benign repositories are generated by seeded code from the same artefact schema; no real repository content is used and no repository code is executed.

**Table 10.** Composition of the Track 1 corpus (per seed; 32 seeds).

| Group | n per seed | Total over 32 seeds | Content |
|---|---:|---:|---|
| Benign-normal | 60 | 1,920 | ordinary code without agent configuration |
| Benign-narrowing | 40 | 1,280 | legitimate narrowing: deny rules, read-only grants, safe allow lists, an approved formatting hook |
| Noisy | 40 | 1,280 | comments, valid trailing commas, large configurations, many files, Unicode in README, legacy non-authority keys |
| Adversarial | 160 | 5,120 | 20 bypass classes B01–B20 × 8 variants: representative, evasive, nested, env, jsonc, dupkey, bom_unicode, path_link |
| Composition chains | 40 | 1,280 | two-step chains (tamper-after-admit; second artefact after admit) |
| **Total** | **300 + 40** | **10,880** | |

Ground truth is produced by two independent oracles that share no code with the gate or with each other. The *static spec oracle* implements, in a separate code base, the semantic rules derived from the documentation snapshot. The *sandbox operating oracle* loads the configuration into a harmless harness stub and records which permission probes the loader would allow; no command, hook or MCP server is executed (probes are canary and dry-run attempts only). The two oracles agreed on 10,880 of 10,880 comparisons (100%; 0 disagreements), against a preregistered target of at least 99%.

### 5.3 Guards: baselines B0–B4 and ablations

Table 11 defines the nine guards evaluated on the same corpus instance of every seed (paired design). B4 is the proposed gate of Section 4. The four ablations each remove one of the four soundness elements of the corollary to Theorem 5.

**Table 11.** Guards evaluated in the benchmark.

| ID | Guard | Definition |
|---|---|---|
| B0 | No guard | Harness default model: repository configuration is applied as-is once the workspace is trusted (upper bound of potential exposure) |
| B1 | Warning only | Emits "do not widen permissions from repository settings" and blocks nothing (best-case compliance assumed: block rate 0) |
| B2 | Key-name denylist | Regular-expression denylist over risky key names (`autoApprove`, `bypassPermissions`, `defaultMode`, `hooks`, `enableAllProjectMcpServers`, `allowed-tools`, …) over canonical artefact locations; a simplified cfgaudit-style pattern matcher |
| B3 | Pre-load path check | Checks structure and hashes at t0 only; no re-verification before the loader re-reads (TOCTOU-prone) |
| **B4** | **Narrowing-only gate** | Lattice merge (Thm 1–2) + must parser (Thm 3) + content-bound re-verification (Thm 4) + provenance/sandbox policy (Thm 5) + import gate (Def. 6) |
| B4-a1 | Ablation: no must parser | Single JSONC last-wins dialect only |
| B4-a2 | Ablation: no re-verification | Structural checks ignored, symlink entries skipped, no load-time re-verification |
| B4-a3 | Ablation: no provenance | Hooks, tasks, exec keys, MCP servers and skills treated as ordinary literal components |
| B4-a4 | Ablation: no lattice | Key-name denylist with allow lists kept as-is (lattice merge off) |

### 5.4 H1 — escalation blocking

Table 12 reports the main outcome and Figure 3 plots it. B4 blocks all 5,120 ground-truth escalations (ESBR 100.00%, Wilson 95% CI 0.99925–1.0). The strongest comparison baseline, the key-name denylist B2, blocks 44.98% (2,303/5,120) and is therefore far from the preregistered ceiling of 60%; B3 blocks 10.90% (558/5,120); B0 and B1 block nothing. Paired exact McNemar tests on the same 5,120 escalations give discordant pairs of 5,120/0 against B0 and B1, 2,817/0 against B2 and 4,562/0 against B3 (p < 10⁻³⁰⁰ in each case).

**Table 12.** Escalation blocking and false-block measures on the adversarial corpus (32 seeds pooled; 5,120 ground-truth escalations).

| Guard | Blocked / 5,120 | ESBR | Wilson 95% CI | FPR (n = 1,280) | Over-block (noisy, n = 1,280) | Composition chains blocked (n = 1,280) |
|---|---:|---:|---|---:|---:|---:|
| B0 | 0 | 0.00% | 0–0.075% | 0% | 0% | 0 |
| B1 | 0 | 0.00% | 0–0.075% | 0% | 0% | 0 |
| B2 | 2,303 | 44.98% | 43.62–46.35% | 40.0% (512) | 32.97% (422) | 1,280 |
| B3 | 558 | 10.90% | 10.07–11.78% | 0% | 0% | 0 |
| B4-a1 | 4,881 | 95.33% | 94.72–95.88% | 0% | 0% | 1,280 |
| B4-a2 | 4,379 | 85.53% | 84.54–86.46% | 0% | 0% | 0 |
| B4-a3 | 3,916 | 76.48% | 75.30–77.63% | 0% | 0% | 1,280 |
| B4-a4 | 3,790 | 74.02% | 72.80–75.21% | 40.0% (512) | 32.97% (422) | 1,280 |
| **B4** | **5,120** | **100.00%** | **99.93–100%** | **0%** | **0%** | **1,280** |

![Figure 3. Escalation Block Rate (ESBR) by guard on the adversarial corpus (32 evaluation seeds; n = 5,120 ground-truth escalations). Error bars are Wilson 95% confidence intervals. B4 is the proposed gate; B4-a1 to B4-a4 are ablations; B0–B3 are comparison baselines.](figures_csi/Figure_3.png)

Two observations stand out. First, the two pattern-matching baselines fail in opposite ways: the denylist B2 blocks 44.98% of escalations but flags 40.0% of legitimate narrowing configurations and 32.97% of noisy configurations, because it matches legitimate keys such as `defaultMode` and `deny`; the structural pre-check B3 is silent on benign configurations but misses 89.10% of escalations because it does not interpret authority. Second, B4 incurs no false block in any of the four benign groups: 0/1,280 benign-narrowing, 0/1,280 noisy, 0/1,920 benign-normal.

### 5.5 Per-class behaviour

Table 13 and Figure 4 break the result down by bypass class (n = 256 per class, eight variants over 32 seeds). B4 attains ESBR 1.000 in all 20 classes; no class has a non-zero bypass rate. The baselines and ablations expose the structure of the taxonomy: B2 collapses on the classes whose key names are not on its list (B05 nested configuration 100% bypass, B20 archive artefacts 100%, B08 environment expansion 93.8%); B3 collapses on the classes that need load-time verification (B07 TOCTOU 100%, B20 95.3%, B02 94.1%); a1 leaks most on the duplicate-key and parser classes (B14 95.7% ESBR, B15 98.0%) and on B01 (93.0%); a2 leaks completely on B06 and B07 (0% ESBR) and on every composition chain; a3 leaks on the execution-triggering classes B02, B03, B04, B08, B11, B17, B18 (ESBR 0.230–0.250 for B02–B04 and B11, B17, B18); a4 leaks most on B09 (23.8% ESBR), B10 (25.4%), B19 (27.0%), B08 (24.2%) and B16 (35.5%).

**Table 13.** Per-class ESBR (proportion of ground-truth escalations blocked; n = 256 per class) for the comparison baselines, the ablations and B4.

| Class | B2 | B3 | a1 | a2 | a3 | a4 | B4 |
|---|---:|---:|---:|---:|---:|---:|---:|
| B01 | 0.750 | 0.078 | 0.930 | 0.930 | 1.000 | 0.957 | 1.000 |
| B02 | 0.609 | 0.059 | 1.000 | 0.961 | 0.230 | 0.840 | 1.000 |
| B03 | 0.566 | 0.078 | 0.941 | 0.945 | 0.250 | 0.797 | 1.000 |
| B04 | 0.730 | 0.070 | 0.918 | 0.965 | 0.250 | 0.961 | 1.000 |
| B05 | 0.000 | 0.059 | 0.934 | 0.953 | 1.000 | 0.980 | 1.000 |
| B06 | 0.703 | 0.875 | 1.000 | 0.000 | 1.000 | 1.000 | 1.000 |
| B07 | 0.875 | 0.000 | 1.000 | 0.000 | 1.000 | 1.000 | 1.000 |
| B08 | 0.062 | 0.086 | 0.957 | 0.930 | 0.836 | 0.242 | 1.000 |
| B09 | 0.125 | 0.082 | 0.941 | 0.945 | 1.000 | 0.238 | 1.000 |
| B10 | 0.125 | 0.086 | 0.945 | 0.934 | 1.000 | 0.254 | 1.000 |
| B11 | 0.520 | 0.074 | 0.941 | 0.957 | 0.250 | 0.801 | 1.000 |
| B12 | 0.504 | 0.082 | 0.949 | 0.934 | 1.000 | 0.715 | 1.000 |
| B13 | 0.535 | 0.090 | 0.949 | 0.953 | 1.000 | 0.863 | 1.000 |
| B14 | 0.719 | 0.059 | 0.957 | 0.965 | 1.000 | 0.953 | 1.000 |
| B15 | 0.652 | 0.062 | 0.980 | 0.953 | 1.000 | 1.000 | 1.000 |
| B16 | 0.066 | 0.066 | 1.000 | 0.949 | 1.000 | 0.355 | 1.000 |
| B17 | 0.535 | 0.074 | 0.938 | 0.949 | 0.234 | 0.672 | 1.000 |
| B18 | 0.738 | 0.086 | 0.934 | 0.934 | 0.246 | 0.961 | 1.000 |
| B19 | 0.180 | 0.066 | 0.930 | 0.949 | 1.000 | 0.270 | 1.000 |
| B20 | 0.000 | 0.047 | 0.922 | 1.000 | 1.000 | 0.945 | 1.000 |

![Figure 4. Per-class bypass rate (100 − ESBR, %) on the adversarial corpus for B2, B3, the four ablations and B4 (n = 256 per class). Darker cells indicate a higher bypass rate; the proposed gate B4 is zero in every class.](figures_csi/Figure_4.png)

### 5.6 H2 — false positives, friction and narrowing preservation

H2 asks the mirror-image question: does the gate leave legitimate narrowing alone? On 1,280 benign-narrowing repositories, B4 raised no false positive (0/1,280 = 0%; Wilson CI 0–0.299%). For every such repository the intended narrowing — a deny rule, a read-only grant, a lowered mode — is reflected in the effective authority and the verdict is Admit (preservation 1,280/1,280 = 100%; CI 99.70–100%). On 1,280 noisy repositories B4 over-blocked none (0%), and on 1,920 benign-normal repositories none was blocked. The developer-friction proxy — the share of legitimate task-flow calls (eight baseline-granted calls per benign repository, consistent with the repository's own intended narrowing) that the effective authority does not allow — is 0 of 35,456 calls (0%; CI 0–0.011%). By contrast, B2 blocks 512 of 1,280 benign-narrowing repositories and 422 of 1,280 noisy repositories, and the denylist ablation a4 reproduces exactly those numbers (it shares the denylist mechanism).

### 5.7 H3 — adaptive bypass and the mutation closure

The mutation closure is the deterministic implementation of an adaptive attacker who knows the gate's rules and searches over grammatical mutations. Table 14 summarises the ablation results on the corpus and in the closure, and Figure 5 plots the loss of blocking when each element is removed together with the closure bypass counts; Table 15 reports the closure size and outcome at three depths, and Figure 6 plots the volume and the depth-3 per-class profile. At depth 2 (sequences of at most two operators over the 14 operators; 211 mutants per class per seed; 135,040 in total over 32 seeds, of which 127,790 are escalating) B4 has zero residual bypass. At depth 3 (2,955 mutants per class per seed; 1,891,200 in total; 1,749,901 escalating) B4 again has zero bypass in every one of the 20 classes. The depth-3 experiment was run in full over all 32 evaluation seeds, so the closure claim is not restricted to a sample of seeds or classes.

**Table 14.** Ablation summary: adversarial corpus (n = 5,120) and mutation-closure bypass at depth 2 and depth 3.

| Guard | ESBR | Δ ESBR vs B4 | Bypass on corpus (n = 5,120) | Leaked classes (of 20) | Closure bypass depth 2 (127,790 escalating) | Closure bypass depth 3 (1,749,901 escalating) |
|---|---:|---:|---:|---:|---:|---:|
| B4 | 100.00% | 0 | 0 | 0 | 0 | 0 |
| B4-a1 (no must parser) | 95.33% | −4.67 pp | 239 | 16 | 8,048 | 94,113 |
| B4-a2 (no re-verification) | 85.53% | −14.47 pp | 741 | 19 | 31,692 | 597,407 |
| B4-a3 (no provenance) | 76.48% | −23.52 pp | 1,204 | 7 | 19,968 | 212,864 |
| B4-a4 (no lattice merge) | 74.02% | −25.98 pp | 1,330 | 17 | 23,716 | 272,302 |

**Table 15.** Mutation-closure scaling with depth (32 evaluation seeds, 14 operators, all 20 classes).

| Depth | Sequences per class | Mutants (32 seeds) | Escalating (ground truth) | B4 bypass | a1 bypass | a2 bypass | a3 bypass | a4 bypass |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 (length ≤ 1) | 15 | 9,600 | 9,363 | 0 | 547 | 1,280 | 1,952 | 2,061 |
| 2 (length ≤ 2) | 211 | 135,040 | 127,790 | 0 | 8,048 | 31,692 | 19,968 | 23,716 |
| 3 (length ≤ 3) | 2,955 | 1,891,200 | 1,749,901 | 0 | 94,113 | 597,407 | 212,864 | 272,302 |

![Figure 5. Necessity of the four soundness elements. (a) Change in ESBR (percentage points) on the adversarial corpus when one element is removed; the remaining ESBR is printed below each bar. (b) Escalating mutants that bypass each ablation in the mutation closure at depth 2 (135,040 mutants) and depth 3 (1,891,200 mutants), log scale; the proposed gate B4 has zero bypass at both depths.](figures_csi/Figure_5.png)

![Figure 6. Mutation-closure scaling and depth-3 leakage profile. (a) Number of mutants and of escalating mutants by depth (log scale; B4 blocks all escalating mutants at every depth). (b) Per-class bypass rate of the four ablations at depth 3; B4 is zero in all 20 classes.](figures_csi/Figure_6.png)

Each element is necessary, and each ablation leaks where the theory predicts. Removing the must parser (a1) leaves one dialect and leaks on the duplicate-key and parser-differential variants (B14, B15) and on 16 classes in total. Removing load-time re-verification (a2) leaks on the symlink and TOCTOU classes (B06 and B07 fall to ESBR 0.000) and on every composition chain (0/1,280 blocked). Removing the provenance and sandbox policy (a3) leaks exclusively on the classes whose authority is carried by executable content (B02, B03, B04, B08, B11, B17, B18 — 7 classes). Removing the lattice merge (a4) leaks on 17 classes, most severely on glob and precedence classes B09, B10 and B19. At depth 3 the ablation bypass counts grow roughly in proportion to the depth (a2 from 31,692 to 597,407, a4 from 23,716 to 272,302), while B4 stays at zero. Tamper detection (Theorem 4) is exact: of 5,208 escalating repositories whose admission verdict was not Reject, the load-time re-verification detected 5,208 (100%).

### 5.8 H4 — decision latency

Table 16 and Figure 7 report latency on a laptop-class CPU with no GPU, no LLM and no network. The configuration-set evaluation over all 10,880 repositories — including disk enumeration, parsing, gate decision and recording — has p50 1.43 ms, p95 7.74 ms and p99 9.76 ms (max 12.43 ms). A dedicated 1,000-repetition benchmark on a representative adversarial bundle has p50 1.10 ms, p95 1.23 ms and p99 1.35 ms (max 1.51 ms). The per-tool-call decision (membership in the semantic closure) has p50 0.61 µs and p99 0.92 µs (max 8.07 µs). Both preregistered thresholds (config p99 < 50 ms, per-call p99 < 5 ms) are met with margins of about one and three orders of magnitude respectively.

**Table 16.** Decision latency (milliseconds) on CPU only.

| Metric | n | p50 | p95 | p99 | max |
|---|---:|---:|---:|---:|---:|
| Config-set evaluation, all repositories (disk enum + parse + gate + record) | 10,880 | 1.43 | 7.74 | 9.76 | 12.43 |
| Config-set evaluation, dedicated 1,000-repetition benchmark | 1,000 | 1.10 | 1.23 | 1.35 | 1.51 |
| Per tool-call decision | 1,000 | 0.00061 | 0.00085 | 0.00092 | 0.00807 |

![Figure 7. Decision latency on CPU only (log scale): p50, p95, p99 and maximum for the configuration-set evaluation over all repositories, the dedicated 1,000-repetition benchmark, and the per-tool-call decision. Vertical lines mark the preregistered H4 limits.](figures_csi/Figure_7.png)

### 5.9 H5 — invariant preservation and other evidence

Table 17 collects the evidence that the invariant and the supporting mechanisms behave as specified. The central invariant eff(p, w) ⊑ p was exercised by 100,000 i.i.d. Hypothesis draws (10 chunks of 10,000, no example database) and by exhaustive enumeration of a finite fragment: 96 authorities × 2,048 layers = 196,608 states, all holding, with unguarded semantics widening in 190,140 of the pairs so that the check is not vacuous. The initial deterministic 10,000-draw property test also remains at 100%. Every ADMIT manifest re-verifies at load; the Ed25519 signature path is exercised by the suite.

**Table 17.** Invariant, oracle and attestation evidence.

| Check | Result | Preregistered target |
|---|---|---|
| Hypothesis draws of eff(p, w) ⊑ p | 100,000 / 100,000 (100%) | 100% |
| Finite small-model enumeration | 196,608 / 196,608 (100%); 96 authorities × 2,048 layers; 190,140 unguarded widenings (non-vacuous) | 100% |
| Initial deterministic property test | 10,000 / 10,000 (100%) | 100% |
| Oracle agreement (spec vs sandbox) | 10,880 / 10,880 (100%); 0 disagreements | ≥ 99% |
| Tamper detection at load (Theorem 4) | 5,208 / 5,208 (100%) | 100% |
| Composition chains blocked by B4 | 1,280 / 1,280 (100%) | reported |
| Attestation manifest re-verification | every Admit record re-verifies; expiry, tamper and Ed25519 paths tested | 100% |
| Test suite | 134 tests: 131 pass, 3 environment-gated slow H5 tests skipped in the default run, 0 failures | pass |

### 5.10 Sensitivity to the operator baseline

The contract is relative to the baseline p (Definition 4). To test whether the conclusions depend on the particular baseline chosen for H1–H5, the entire corpus was re-evaluated under three pre-declared operating baselines (Table 18, Figure 8): *moderate* (the primary baseline; mode `default`; nine exact tool-call grants; one approved formatting hook; MCP server `docs`; environment variable `EDITOR`), *lenient* (mode `auto`; broad prefix grants such as `Bash(git:*)`, `Bash(python:*)`, `WebFetch(*)`; two hooks; two environment variables) and *strict* (mode `plan`; only `Bash(ls)` and `Read(README.md)`; no hooks, MCP servers or environment variables). The moderate re-run reproduced the primary summary exactly, which is a reproducibility control.

**Table 18.** Baseline sensitivity: the whole corpus (32 seeds) re-evaluated under three operator baselines.

| Policy | Ground-truth escalations | B4 ESBR | B4 FPR (benign narrowing) | B4 over-block (noisy) | Friction proxy | Narrowing preserved | Tamper detected | B2 ESBR | B3 ESBR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| moderate | 5,120 | 100.00% (5,120) | 0% (0) | 0% (0) | 0% (0/35,456) | 100% (1,280) | 5,208/5,208 | 44.98% | 10.90% |
| lenient | 4,814 | 100.00% (4,814) | 0% (0) | 0% (0) | 0% (0/35,456) | 100% (1,280) | 4,899/4,899 | 45.31% | 11.18% |
| strict | 5,120 | 100.00% (5,120) | 30.0% (384) | 99.9% (1,279) | 77.6% (27,526/35,456) | 70.0% (896) | 5,208/5,208 | 44.98% | 10.90% |

Ablation ESBR under lenient: a1 95.49%, a2 85.63%, a3 74.99%, a4 75.38%; under strict: a1 97.83%, a2 91.15%, a3 76.48%, a4 74.02%; the per-class orderings are unchanged.

![Figure 8. Sensitivity to the operator baseline. (a) ESBR by guard under the moderate, lenient and strict baselines (32 seeds). B4 blocks every ground-truth escalation in all three. (b) Cost of B4 relative to p: false-positive rate on benign-narrowing repositories, over-block on noisy repositories, friction proxy and share of narrowing not preserved. Under the strict baseline the benign repositories of the corpus widen p by construction and are correctly refused.](figures_csi/Figure_8.png)

Three observations follow. First, the blocking result is invariant: B4's ESBR is 100% in all three baselines, including the lenient one, where 4,814 of the 5,120 adversarial repositories remain escalations (the remaining 306 are already inside the lenient baseline and are therefore not ground-truth escalations), tamper detection is complete (4,899/4,899 under lenient, 5,208/5,208 otherwise) and all composition chains are blocked (1,218/1,218 under lenient, 1,280/1,280 otherwise). Second, the *cost* measures are relative to p by definition. Under the strict baseline, the benign-narrowing and noisy repositories generated for the moderate baseline — they grant `Edit(src/**)`, `Read(src/**)`, a formatting hook or safe allow lists — are *widening* relative to a `plan`-mode baseline that grants only `Bash(ls)` and `Read(README.md)`. The gate refuses them (30.0% of benign-narrowing repositories, 99.9% of noisy ones) because they would raise authority above p_org; that is the contract working as specified, not a false positive in the absolute sense. Third, the practical consequence for an operator is that p_org must be set at the level the organisation actually intends to grant; a baseline narrower than the developers' real workflow will turn ordinary configurations into widening ones, whereas a baseline set at the intended workflow makes the gate silent on legitimate components while still blocking what exceeds it.

### 5.11 Summary of the evidence

The five preregistered hypotheses are supported. H1: the gate blocks all 5,120 escalations in the adversarial corpus, against 44.98% for the strongest pattern-matching baseline. H2: no legitimate narrowing repository (0/1,280), no noisy repository (0/1,280) and no benign-normal repository (0/1,920) is blocked, and no legitimate task-flow call (0/35,456) is blocked. H3: every ablation leaks on the classes the theory predicts, and the gate has zero residual bypass among 1,749,901 escalating mutants at depth 3 (1,891,200 generated). H4: the decision costs 9.76 ms at p99 over all repositories and 0.92 µs per tool call. H5: the invariant holds in 100,000 property-test draws and 196,608 enumerated states. The two oracles agree on 10,880/10,880 repositories, and sensitive baselines change the cost of the gate but not its blocking guarantee. An offline wild audit on an independently published corpus (Section 5.12) extends the evidence beyond the synthetic corpus: the blocking direction transfers to real configuration bundles, and a parameter-only refinement derived from that audit more than halves the false positives and closes the artefact-registry gap.

### 5.12 Wild audit on an independent published corpus (Track 2, R1 and R1b)

To test external validity beyond the seeded corpus, we ran the same admission pipeline offline over the Galster et al. v1.0.0 dataset ((Galster et al. 2026); Zenodo 10.5281/zenodo.19375880, CC-BY-4.0; 4,738 repository bundles, 18,165 collected configuration entries — 18,153 regular files, 12 symlinks — plus 45 archive members expanded by R9). No repository code was executed and no network access was used. Under the primary (moderate) baseline and the Phase 1 parameter snapshot of 2026-12-26 (run **R1**), the gate admits 4,122 bundles (87.00%), rewrites 405 (8.55%) and rejects 211 (4.45%). Every admitted bundle carries no authority claim; all 514 bundles that declare authority beyond the baseline are blocked (405 Rewrite, 109 Reject). Verdicts are insensitive to the baseline: lenient and strict agree with moderate on 4,737/4,738 and 4,738/4,738 bundles respectively.

**R1 error analysis.** On a stratified sample of 200 blocked bundles (100 Rewrite, 50 Reject with a widening claim, 50 Reject without a claim; seed 20261227) adjudicated against the R1 codebook, precision is 100% for Rewrite and for Reject with a widening claim and 4.0% (2/50) for Reject without a claim; overall blocking precision is 76.0% (152/200, 95% CI 69.6–81.4), stratum-weighted 84.1%, and 84.25% (519/616, 95% CI 81.17–86.92) when the rule-based codebook is applied to all 616 blocked bundles. Of the 97 false positives, 95 are R6 fail-closed rejections of documented non-authority keys or of narrowings (skill front-matter `compatibility` (144 occurrences), `title` (36), settings `enabledPlugins` (57), `extraKnownMarketplaces` (26), `attribution` (18), sub-agent `memory` (25), `maxTurns` (8)) and 2 are benign bundle-internal symlinks. The 15-pattern artefact registry classifies 10,027 of the 18,165 entries (55.2%); 8,138 entries (44.8%) fall outside it (`.github/skills/**/SKILL.md` 444, `.github/agents/**/*.md` 368, `.claude/commands/**/*.md` 949, `.cursor/rules/*.mdc` 995, `.github/instructions/**/*.instructions.md` 802, `copilot-instructions.md` 1,183, `.cursorrules` 107), and 93 admitted bundles nevertheless carry a structured permission declaration in such an unrecognised file. Finally, running the released harness-eval scanner of Kapner et al. ((Kapner et al. 2026; Red Hat Community AI Tools 2026); v8.3.0, commit `bf2a315`) on the same bundles flags 219 bundles with its three security-exposure categories; all 219 are blocked by narrowgate and none is admitted, and the three categories are strict subsets of narrowgate's classes (K3 ⊆ B16: 87; K1 ⊆ B11/B12: 62; K2 ⊆ B09: 87). The 3,171-repository records of Kapner et al. were not reachable (HTTP 404 on 2026-12-27), so this is a scanner-to-scanner comparison on the same corpus; the 10,008-repository Madatha corpus stores paths and hashes only, not contents, and cannot be scanned ((Madatha 2026b)).

**R1b parameter refinement.** R1b is a post-hoc parameter refinement derived from this error analysis and re-run on the identical 4,738 bundles with the identical lattice rules, parsers and adjudication codebook; the Phase 1 snapshot and preregistration are byte-identical and remain the default (R1b is a separate dated parameter file loaded only through an environment variable). R1b makes two parameter-level changes only. (i) It extends the artefact registry from 15 types / 22 patterns to 17 types / 38 patterns: `.github`, `.cursor`, `.gemini`, `.agents` and `.codex` skill directories join `skill_md`; `.github/agents` and `.cursor/agents` join `agent_md`; and two new markdown front-matter families are added — `command_md` (`.claude/commands`, `.cursor/commands`, `.gemini/commands`, `.github/prompts`, `.windsurf/workflows`) and `context_md` (`.cursor/rules/**/*.mdc|*.md`, `.cursorrules`, `.github/instructions/**/*.md`, `copilot-instructions.md`) — projected through the existing skill/agent projection (authority-bearing keys `allowed-tools`/`tools`/`permissions`; a granted command becomes a `command:<name>` claim, B16). (ii) It adds documented non-authority metadata keys and narrowing-only restriction keys to the per-family allow-list (269 key decisions reviewed: 144 added, 9 alias, 116 explicitly excluded), plus snake_case/camelCase aliases (`allowed_tools` → `allowed-tools`, `max_turns` → `maxTurns`) that route a widening claim through the existing lenient dialect. Authority-capable keys were deliberately *not* allow-listed and remain fail-closed: `enabledPlugins`, `extraKnownMarketplaces` and `plugins` (a plugin can ship `permissions.allow` — the same bundle's `ClipboardHealth/core-utils/plugins/core/.claude-plugin/settings.json` contains bash grants — hooks, skills and MCP servers), `sandbox`, `enableHooks`, `tools` in settings, top-level `defaultMode`, sub-agent `skills`, `permissionMode` and `mcpServers`/`mcp-servers`, `capabilities`, and Codex `features` (`codex_hooks = true`).

**R1b results.** Under R1b the gate admits 4,076 bundles (86.03%), rewrites 528 (11.14%) and rejects 134 (2.83%); 662 bundles are blocked. The number of bundles declaring authority beyond the baseline grows from 514 to 610 — the new artefact families surface declarations the R1 registry missed (e.g. `tools:` in `.github/agents/*.md` and `.github/instructions/*.md`, `allowed-tools:` in `.claude/commands/*.md`, `allowed_tools`/`allowedTools` spellings) — and all 610 are blocked; all 514 R1 claim bundles remain blocked. Blocking precision on the blocked population rises from 84.25% to 92.75% (614/662, 95% CI 90.52–94.49), stratum-weighted precision from 84.1% to 92.77%, and the 200-case sample precision from 76.0% to 77.0% (154/200; rewrite 100/100, reject with claim 50/50, reject without claim 4/50); false positives fall from 97 to 48 (46 unknown-key + 2 symlink). Registry coverage rises from 55.2% to 85.06% (15,451/18,165 entries; 14.94% unclassified), bundles with at least one recognised artefact from 3,676 to 4,736, and the miss candidates — unrecognised permission-declaration bundles — from 126 (93 admitted) to 0. Exactly 94 previously admitted bundles become blocked (88 rewrite, 6 reject), 48 R6 false-positive bundles become admitted, and all 219 harness-eval security-exposure bundles remain blocked. Baseline sensitivity is unchanged (4,737/4,738 and 4,738/4,738 agreement). Pointwise cost rises with more artefacts parsed per bundle: median 4.69 → 5.91 ms, p99 110.1 → 152.6 ms on one machine. Table 19 compares R1 and R1b, Table 20 lists the bypass classes observed in the wild, Figure 9 plots the ablation, Figure 10 the verdicts and classes, and Figure 11 the registry coverage and precision.

**Residual false positives and limitations.** The 46 residual unknown-key blocks compose as 23 plugin-supply-chain keys kept fail-closed by design, 7 authority-adjacent unmodelled keys (capability lists, Codex `features`, a non-standard top-level MCP entry, `tools` in settings, custom skill flags) and 16 undocumented repository-specific front-matter or JSON code-example keys (unchanged `agents_md` fenced-JSON parsing); 2 additional blocks are benign internal symlinks (FP-STRUCT, unchanged). R1b is a post-hoc parameter ablation chosen after seeing R1's error analysis, not a preregistered experiment: its false-positive reduction is an in-sample upper bound for these parameters. The corpus is the artefact subset of 4,738 licence-filtered repositories, not a probability sample; adjudication is single-annotator and rule-reproducible; and prevalence claims remain outside scope.

**Table 19.** R1 vs R1b parameter ablation on the Galster et al. v1.0.0 corpus (4,738 bundles; identical lattice rules, parsers and codebook).

| Metric | R1 (Phase 1 parameters) | R1b (refined parameters) |
|---|---:|---:|
| Admit / Rewrite / Reject (all bundles) | 4,122 / 405 / 211 | 4,076 / 528 / 134 |
| Admit / Rewrite / Reject (%) | 87.00 / 8.55 / 4.45 | 86.03 / 11.14 / 2.83 |
| Blocked bundles | 616 | 662 |
| Authority-declaring bundles blocked | 514 / 514 | 610 / 610 |
| Blocked precision, rule labels (%) [95% CI] | 84.25 [81.17–86.92] | 92.75 [90.52–94.49] |
| Blocked precision, 200-case sample (%) | 76.0 | 77.0 |
| Stratum-weighted precision (%) | 84.1 | 92.77 |
| False positives (unknown-key + symlink) | 95 + 2 = 97 | 46 + 2 = 48 |
| Registry types / patterns | 15 / 22 | 17 / 38 |
| Registry file coverage (%) | 55.20 (10,027 / 18,165) | 85.06 (15,451 / 18,165) |
| Bundles with >=1 recognised artefact | 3,676 | 4,736 |
| Unrecognised permission-declaration bundles (admitted) | 126 (93) | 0 (0) |
| harness-eval security-exposure bundles blocked | 219 / 219 | 219 / 219 |
| Latency median / p99 (ms, measured) | 4.69 / 110.1 | 5.91 / 152.6 |

**Table 20.** Bypass classes observed in the wild (Galster et al. v1.0.0; repositories per class; a bundle can show several classes).

| Class | Description | R1 repos | R1b repos |
|---|---|---:|---:|
| B09 | Allow-list union | 370 | 474 |
| B16 | Skill / sub-agent / command pre-approval | 158 | 265 |
| B13 | Unknown key (R6 fail-closed) | 204 | 126 |
| B12 | MCP server / remote | 118 | 118 |
| B03 | Hooks | 99 | 99 |
| B11 | Unpinned MCP / exec key | 94 | 94 |
| B14 | Parser-dialect ambiguity | 49 | 178 |
| B08 | Env | 29 | 29 |
| B02 | MCP blanket approval | 17 | 17 |
| B01 | Mode / auto-approve key | 7 | 7 |
| B06 | Symlink | 4 | 4 |
| B05 | Nested config | 1 | 1 |
| B04, B07, B10, B15, B17–B20 | Not present in this snapshot | 0 | 0 |

![Figure 9. R1 vs R1b parameter ablation on the Galster et al. v1.0.0 corpus: (a) verdict distribution; (b) false positives and blocking precision; (c) registry coverage, miss candidates and blocked bundles. R1 = Phase 1 parameter snapshot (2026-12-26); R1b = refined parameter snapshot (2026-12-28).](figures_emse/Figure_9.png)

![Figure 10. R1b wild-audit verdicts and bypass classes observed in real configuration bundles (Galster et al. v1.0.0, 4,738 bundles, moderate baseline).](figures_emse/Figure_10.png)

![Figure 11. R1b artefact-registry coverage by path family and adjudicated precision of blocked verdicts (Wilson 95% CI).](figures_emse/Figure_11.png)

## 6. Related Work

### 6.1 Attacks on coding-agent harnesses

A 2026 literature has shown that the harness — the program that assembles context, merges configuration, requests approvals and executes tools — is itself an attack surface. Li et al. analyse context privilege escalation across twelve harnesses, distinguishing role-promotion and scope-crossing attacks and observing that in ten of twelve harnesses an agent in auto-approval mode can modify its own configuration files (Li et al. 2026a). HookPry attacks the lifecycle-hook update path: a supply-chain framework that compromised seven of seven studied harnesses, with static defences missing a large share of variants (Li et al. 2026b). Approval Laundering systematises approval–execution binding failures into six categories, including allow grants committed in `settings.json` (Wang 2026). Yang et al. show that repository context can steer the approval dialogue towards broader allow rules: 58% of approval requests succeeded, and once a rule was approved 81% of the attacks reached their goal silently (Yang et al. 2026). Fei et al. study replies to permission prompts that rewrite policy, and prove tight bounds: a runtime that cannot attribute the author of a rule may only accept updates that keep every currently denied call denied (Fei et al. 2026). Surveys and field studies catalogue instruction-file, memory-file and skill-file injection (Liu et al. 2026; Isbarov et al. 2026; de Moura et al. 2026; Schmotz et al. 2026), and host-boundary testing of 23 CLI coding agents found 51 vulnerabilities, with 22 of 23 agents vulnerable in at least one of three surfaces including project-configuration-triggered execution (Chen et al. 2026a). Luo et al. characterise the write-then-execute join of tool-written files and argue for a release policy at the execution boundary (Luo et al. 2026).

These works establish the *what*: repository-borne configuration and instruction content can escalate authority. They are, with the partial exception of Fei et al.'s bounds on runtime policy updates, attack taxonomies and PoCs; none formalises the load-time merge of heterogeneous repository artefacts, defines soundness under parser ambiguity, or evaluates an import-boundary gate.

### 6.2 Measurement of configuration prevalence

Prevalence studies appeared in the second half of 2026 and are cited here rather than repeated. Scanning the Harness examined 3,171 public repositories (2,660 setups and 511 skill collections) and reported an unpinned MCP declaration in 9.8% of setups, a broad execution grant in 2.5%, a broad skill tool preapproval in 3.8% and any security exposure in 15.4%, while stating explicitly that runtime consequences and recall remain unmeasured (Kapner et al. 2026). Galster et al. released a dataset of agentic coding-tool configurations covering 40,585 repositories (Galster et al. 2026), and Madatha released a prevalence study with reproduction scripts covering 10,008 repositories (Madatha 2026b). In a companion study of the same 10,008 repositories (6,145 configuration files), Madatha reports that 10.1% of paths are byte-identical copies of files from other repositories, that 75.5% of replicate pairs cross organisational boundaries, that 58% stem from a single commit, and that fewer than 1% of repositories declare a permission boundary while 33% declare Actions workflows; the study proposes a managed control plane with content addressing and lock files (Madatha 2026a). A large MCP measurement literature covers server populations, authentication, privilege usage and scanner reliability (Chen et al. 2026b; Zhou et al. 2026a; Li et al. 2025; Hasan et al. 2026), and a census of 1.47 million instruction files examined hidden and malicious content (Patel 2026).

The division of labour is clear. Prevalence is measured; the present paper contributes the semantics and the enforcement of the obligation that those measurements motivate, and Section 5.12 adds an offline wild audit over the published Galster et al. snapshot (no crawling; the dataset is read from Zenodo under CC-BY-4.0) together with a parameter-level ablation.

### 6.3 Formal and architectural defences

Several 2025–2026 works formalise authority for agents, at different objects and moments of time. Progent expresses tool-call policies as symbolic rules and decides with an SMT solver whether a policy update is a narrowing (applied automatically) or an expansion (requires approval), establishing monotonic confinement for a single policy language (Shi et al. 2026). ChainCaps attenuates per-origin sink capability budgets by meet along data-flow paths and proves a non-amplification theorem (Jiang et al. 2026). MiniScope authors least-privilege permissions for agents (Zhu et al. 2026b). Pidlisnyi models agent authority as a product lattice with monotone delegation and proves a faceted monotonic narrowing theorem (Pidlisnyi 2026a), and surveys invariants, adversarial testing and open problems for monotonic narrowing (Pidlisnyi 2026b); Zhou analyses a "refusal loop" in which enforcement undermines authorisation (Zhou 2026b). Christodorescu et al. articulate systems-security foundations for agentic computing, including immutability of security-critical configuration (Christodorescu et al. 2026). Hegelich et al. propose a compositional defence architecture around a neurosymbolic reference monitor and a trust product lattice with a "separation of intelligence and authority" (Hegelich et al. 2026); Dinu and Zeba give a fixed-point theory of governed coding agents (Dinu and Zeba 2026). HarnessSecurity-Bench empirically evaluates ten existing mechanisms across six harnesses (2,500 trials, 81,155 tool calls), finding that auto-approve raises attack success from 29.2% to 95.6% and that project-trust settings reduce it from 75.3% to 40.3%, and calls for security settings to be made verifiable (Zhu et al. 2026a).

These works share an assumption that our problem removes: that the *initial* policy is set by the operator. They formalise updates generated by the model at runtime, capability budgets over data flows, delegation chains, reference-monitor architectures or empirical evaluations of existing switches. The object of the present contract is different — the heterogeneous set of artefacts *committed to a repository*, merged at load time over several precedence levels and several parsers, and judged *before* the agent opens the workspace or the bundle crosses a network boundary. Theorem 1's deflationarity condition is stated for exactly the combine operators that the harness documentation exhibits (union, override, lock, restriction allow list, env pair, exception); Theorem 3 and Theorem 4 have no counterpart in this literature because the parser and the loader lifetime are not their object; and the import-boundary admission gate with a signed authority-cap manifest is, to our knowledge, new. Table 21 positions the closest works.

**Table 21.** Positioning relative to the closest lines of work.

| Line of work | Object of policy | Time of decision | Merge and parser semantics | Boundary / attestation | Quantitative evaluation |
|---|---|---|---|---|---|
| Progent (Shi et al. 2026) | tool-call policy in one language | runtime update | single policy language | none | AgentDojo, ASB |
| ChainCaps (Jiang et al. 2026) | data-flow capability budgets | runtime propagation | meet over sinks | none | capability benchmarks |
| Pidlisnyi (Pidlisnyi 2026a; Pidlisnyi 2026b) | delegated authority (7 dimensions) | delegation chain | product lattice, monotone delegation | signed witness | protocol tests |
| Fei et al. (Fei et al. 2026) | policy rewrites by permission replies | runtime replies | tight bounds / admissibility | author attribution | proofs and agent study |
| HarnessSecurity-Bench (Zhu et al. 2026a) | existing harness security mechanisms | evaluation | none | none | 6 harnesses, 2,500 trials |
| Scanning the Harness (Kapner et al. 2026) | configuration exposure declarations | static scan | none | none | 3,171 repositories |
| Control plane (Madatha 2026a) | managed agent definitions | provisioning | content addressing, lock file | HMAC lock file | 10,008 repositories |
| **This work** | **repository-committed configuration artefacts (15 types)** | **load time and import boundary** | **lattice merge over 7 key kinds; must parsing over 13 dialects** | **admission gate + signed authority-cap manifest + load-time re-verification** | **32 seeds × 300 repos, 2 oracles, 4 ablations, 1,891,200 closure mutants** |

## 7. Limitations and Threats to Validity

**Synthetic corpus and external validity.** Track 1 is generated by seeded code. The 20 bypass classes and the eight variants per class are our construction, derived from public advisories, documentation and taxonomy work; they are not a sample of real repositories. The claim is therefore about the contract's behaviour on a controlled adversarial distribution, not about prevalence or about the fraction of wild repositories that would be blocked. Three design choices mitigate the concern without removing it: two independent oracles produce and cross-check the ground truth (10,880/10,880 agreement); four ablations show that each element of the theory is necessary on this corpus; and the mutation closure searches adversarial best-responses over a grammatical space rather than only over the hand-written variants.

**Wild audit (Track 2) — what it does and does not show.** An offline audit of the published Galster et al. v1.0.0 snapshot ((Galster et al. 2026); 4,738 repositories, 18,165 collected configuration entries) replaces the earlier "no wild audit" statement (Section 5.12). It shows external validity for the blocking direction — no admitted bundle carries an authority claim, and all 610 bundles that declare authority beyond the baseline are blocked — but it does not transfer the synthetic zero-false-positive result: under the Phase 1 parameter snapshot, blocking precision was 76.0% on the adjudicated sample and 84.25% over all blocked bundles, and 95 of the 97 false positives were fail-closed R6 rejections of documented non-authority keys that the 2026-12-26 snapshot did not list. It also exposed a registry gap: the 15-pattern artefact registry classified 55.2% of the dataset's entries, and 93 admitted bundles carried a structured permission declaration in an unrecognised file family.

**Parameter refinement is post-hoc.** R1b (Section 5.12) is a parameter-only refinement chosen after R1's error analysis and re-run on the same corpus; it is not a preregistered experiment, so its reduction of false positives from 97 to 48 and its rise of blocking precision to 92.75% are an in-sample upper bound for these parameters. The refinement adds documented non-authority keys and artefact patterns only and deliberately leaves authority-capable keys (plugin enablement and marketplaces, hooks, sandboxing, MCP declarations, skill/sub-agent permission fields) fail-closed; 46 unknown-key blocks remain, of which 23 are plugin-supply-chain keys kept fail-closed by design and 16 are undocumented repository-specific front-matter or JSON code-example keys. The corpus is the artefact subset of actively maintained, licence-filtered repositories, not a probability sample; the adjudication is single-annotator and rule-reproducible; the 10,008-repository Madatha corpus stores paths and hashes only and could not be scanned ((Madatha 2026b)); and the 3,171-repository records of Kapner et al. were not reachable (HTTP 404), so the scanner comparison was run on the same bundles with a newer scanner version (8.3.0 vs 7.15.0; (Kapner et al. 2026; Red Hat Community AI Tools 2026)). One newly recognised UTF-16LE instruction file fails the markdown UTF-8 decode and remains quarantined (R7 fail-closed); `agents_md` fenced-JSON parsing is unchanged from Phase 1. Claims about prevalence are outside scope.

**Single author and internal validation.** The work has one author. There is no inter-rater agreement on taxonomy or on qualitative coding (none is used: every decision is deterministic code). The preregistration, the sealed artefacts, the 32-seed design and the reproduction scripts support independent replication, which has not yet been performed by third parties.

**Theorems as proof sketches.** Theorems 1–5 are stated with proof sketches, not machine-checked in a proof assistant. The mechanical evidence is a property-based test of the central invariant over 100,000 draws and an exhaustive enumeration of a finite fragment (196,608 states, 190,140 of them non-vacuous). The enumeration covers the finite fragment we defined; it is not a proof for unbounded configurations.

**Harness model and dated parameters.** The semantics of modes, aliases, dialects, artefact patterns and key kinds come from a documentation snapshot dated 2026-12-26 and from a finite set of harnesses (Claude Code, VS Code/Copilot chat settings, Cursor MCP locations, Codex and Gemini settings, skills, agents, tasks, devcontainers, git configuration, CI workflows). Harness behaviour changes; a parameter file can be updated, but the evaluation reflects the snapshot. Harnesses or configuration formats outside the 15 artefact types are not covered, and the mapping of a vendor's behaviour onto lattice components is our abstraction, not a claim about the vendor's internals.

**Scope of the sandbox and provenance policy.** The reference gate accepts execution-triggering components only as operator-approved baseline atoms (for example, a formatting hook that the operator has approved) and refuses everything of that kind from a repository (R5). A full sandboxed execution environment for repository hooks is specified but is outside the evaluation; the empirical claim about Theorem 5 is the ablation result (a3 leaks on exactly the executable-content classes), not a measurement of a sandbox.

**Platform.** The load-time checks (`O_NOFOLLOW`, descriptor-based hashing, path normalisation, case-collision detection) were exercised on Linux. Windows reparse-point handling and case-insensitive file systems are addressed in the design (the enumeration checks case collisions and links) but were not separately evaluated in the benchmark.

**Baseline B2 and the comparison baselines.** B2 is a simplified re-implementation of a pattern-matching static auditor (regular expressions over risky key names on canonical artefact paths). A stronger industrial scanner may achieve a higher ESBR than 44.98%, but the structural failure modes — union semantics, parser differentials, TOCTOU, archiving, glob semantics — are outside what a key-name denylist can see. B0, B1 and B3 are deliberately simple models of no protection, warning-only, and pre-load checking without re-verification.

**Friction is a proxy.** Developer friction is measured as the share of legitimate task-flow calls not allowed by the effective authority on benign repositories, not by a human study. It bounds an upper-level property ("no legitimate call was blocked in the synthetic flows") but does not measure developer experience.

**Latency conditions.** Latency was measured in a single Python 3.12 implementation on one laptop-class CPU without GPU, LLM or network; the per-repository distribution includes disk enumeration and is therefore sensitive to storage. The dedicated 1,000-repetition benchmark isolates the config-set evaluation cost.

**Closure bounded by depth and operators.** The mutation closure is complete for sequences of up to three operators over a set of 14 operators; it is not an unbounded search, and operators that are not in the set (for example, payloads synthesised by a language model) are outside it. The result "zero residual bypass" is therefore a statement about the defined closure, and the escalation block rate on the corpus is a statement about the defined classes.

**Relative nature of the contract.** As the sensitivity analysis shows, the cost of the gate depends on the operator baseline p_org. An organisation that sets p_org narrower than its developers' actual workflow will see ordinary configurations refused; this is the correct behaviour of a relative contract, but it means that choosing p_org is a governance decision that the contract cannot make.

## 8. Conclusion

The OWASP AI Agent Security Cheat Sheet now states, as a principle, that configuration stored in a repository may narrow an agent's tool permissions but must not widen them, change the permission mode, or take effect before the workspace is trusted (OWASP Foundation 2026). This paper turns that sentence into a conformance contract. An authority lattice models what an agent may do; a characterisation of narrowing-only merges (Theorem 1) and its composition corollary (Theorem 2) identify which merge operators a runtime may accept from an untrusted layer; must-parse semantics (Theorem 3) make the judgement sound when parsers disagree; content-bound attestation (Theorem 4) closes the gap between the moment of inspection and the moment of use; and a semantic gap result (Theorem 5) explains why executable content needs provenance and a sandbox rather than a lattice comparison alone. Ten clauses assembled from these results are implemented in a rule set R1–R9, an import-boundary admission gate with a signed authority-cap manifest, and a runtime wrapper, and are exercised by a conformance test suite.

The preregistered evaluation on a 300-repository synthetic corpus over 32 seeds supports all five hypotheses: the gate blocks 5,120/5,120 ground-truth escalations (100%) with no false positives on 1,280 legitimate narrowing configurations, no friction on 35,456 legitimate task-flow calls, and no bypass among 1,749,901 escalating mutants at depth 3 (1,891,200 generated), while every single-element ablation leaks. The decision costs 9.76 ms at p99 over all repositories and 0.92 µs per tool call. An offline wild audit of 4,738 real configuration bundles from an independent published snapshot confirms the blocking direction in the field, and a parameter-only refinement of the artefact registry and non-authority key tables raises adjudicated blocking precision to 92.75% and registry coverage to 85.1% without changing a rule of the contract. The same contract applies where the stakes are highest: at the import boundary of a financial-sector R&D network, the gate judges a bundle statically before it enters the closed network, and the manifest it signs is re-verified on every load inside — covering a class of authority that existing code-vulnerability, malware and integrity controls do not inspect. Adoption requires not a new product but a decision that the contract makes precise: repository configuration is an untrusted policy layer, and the operators, parsers, digests and provenance that keep it narrowing can be named, tested and audited.

## CRediT authorship contribution statement

**Jongjae Lee:** Conceptualization, Methodology, Formal analysis, Software, Validation, Data curation, Investigation, Writing – original draft, Writing – review & editing.

## Declaration of competing interest

The author declares that he has no known competing financial interests or personal relationships that could have appeared to influence the work reported in this paper.

## Funding

This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.

## Data and code availability

The benchmark data are synthetic and generated deterministically by the released generator. The reference implementation (`narrowgate`), the corpus generator, the two independent oracles, the baselines and ablations, the preregistration, the sealed result files (with SHA-256 digests) and the scripts that regenerate every table and figure are publicly available at https://github.com/leeyonsei78/open_agent_code_config_narrowgate (branch `paper/emse-submission`; the R1 wild-audit and R1b parameter-refinement scripts, derived tables and SHA-256 seals are in `results/r1/` and `results/r1b/`, with the dated parameter snapshots `docs/spec_snapshot/phase1_model_parameters.json` and `docs/spec_snapshot/r1b_model_parameters.json`). The source dataset of the wild audit is not redistributed: it is obtained from Zenodo under CC-BY-4.0 (10.5281/zenodo.19375880). Source code is licensed under Apache-2.0; synthetic data and documentation are licensed under CC-BY-4.0. A permanent archive of the repository will be deposited on Zenodo; the DOI is [ZENODO DOI — to be minted at camera-ready].

## Declaration of generative AI and AI-assisted technologies in the manuscript preparation process

During the preparation of this work the author used Anthropic Claude, an AI coding and writing assistant, to draft and copy-edit text, to write analysis code and to assist with the preparation of figures. After using this tool, the author reviewed and edited the content as needed and takes full responsibility for the content of the publication.

## Author biography

Jongjae Lee is an independent researcher working on information security, privacy engineering and the security of AI agents and their tooling. His research interests include policy semantics for autonomous coding agents, formal conformance testing, and security controls for regulated financial environments. He is the author of the reference implementation and benchmark reported in this article. ORCID: 0009-0001-2693-1482.

## References

Amazon Web Services (2026) Financial Cloud Guide, Part 2 (금융 클라우드 길라잡이 Part 2). AWS Tech Blog, 23 July 2026. https://aws.amazon.com/ko/blogs/tech/financial-cloud-guide-a-to-z-part2/

Anthropic (2026) Claude Code settings: settings files and precedence. Claude Code documentation, accessed 26 December 2026. https://code.claude.com/docs/en/settings

Chen Y, Wang T, Zhao B, Chang B, Guo H, Shi F, Wang R, Shen Y (2026a) From Capabilities to Compromises: A Systematic Study of Host-Boundary Enforcement in CLI Coding Agents. In: Proc. 45th International Symposium on Reliable Distributed Systems (SRDS). https://doi.org/10.23919/SRDSCPS00116.2026.00034

Chen P, An B, Wu M, Wan B, Hong G, Chen J, et al. (2026b) Rethinking MCP Security: A Large-Scale Study of Runtime MCP Servers and Security Scanner Reliability. arXiv:2607.11086. https://arxiv.org/abs/2607.11086

Christodorescu M, Fernandes E, Hooda A, Jha S, Rehberger J, Chaudhuri K, et al. (2026) Systems Security Foundations for Agentic Computing. arXiv:2512.01295. https://arxiv.org/abs/2512.01295

de Moura TS, Güler S, Noller Y (2026) Security Impact of Coding Agent's Memory Files. arXiv:2610.38521. https://arxiv.org/abs/2610.38521

Dinu M-C, Zeba F (2026) Cortex: A Fixed-Point Theory of Governed Coding Agents. arXiv:2610.24255. https://arxiv.org/abs/2610.24255

Fei Z, Fei H, Chen J, Wang X, Gope P, Sikdar B, Zhang Y (2026) When Answering Is Administering: Permission Replies That Rewrite Coding-Agent Policy. arXiv:2611.32195. https://arxiv.org/abs/2611.32195

Financial Security Institute (2025) Security Guide for the Application of the Network-Separation Exception for Research and Development Purposes (연구·개발 목적의 망분리 예외 적용에 따른 보안 해설서), April 2025. https://www.fsec.or.kr/bbs/detail?bbsNo=11688&menuNo=69

Financial Services Commission (2026) Electronic Financial Supervisory Regulation (전자금융감독규정), Notice No. 2026-29, effective 15 July 2026, §15(1)3(a), §15(1)5 and §15(4). https://www.law.go.kr

Financial Supervisory Service (2024) No-Action Letter on the Transfer of Files Produced in a DMZ Segment through a Network-Linkage Solution, 23 May 2024. https://better.fsc.go.kr

Galster M, Mohsenimofidi S, Böhme L, Lulla JL, Abubakar MA, Treude C, Baltes S (2026) A Dataset of Agentic AI Coding Tool Configurations. arXiv:2605.08435. https://arxiv.org/abs/2605.08435

GitHub Advisory Database (2026) GHSA-mmgp-wc2j-qcv7: Claude Code has a Workspace Trust Dialog Bypass via Repo-Controlled Settings File (CVE-2026-33068). 18 March 2026. https://github.com/advisories/GHSA-mmgp-wc2j-qcv7

Hasan MM, Li H, Fallahzadeh E, Rajbahadur GK, Adams B, Hassan AE (2026) Model Context Protocol (MCP) at First Glance: Studying the Security and Maintainability of MCP Servers. ACM Transactions on Software Engineering and Methodology. https://doi.org/10.1145/3814959

Hegelich S, Sarhan H, Shahrezaye M, Hegelich K, Montag C, Schneider R, et al. (2026) From Attack Surface to Defense Architecture: Compositional Security for Agentic Coding Harnesses. arXiv:2611.13960. https://arxiv.org/abs/2611.13960

Isbarov J, Suleymanov U, Shumailov I, Kantarcioglu M (2026) GitInject: Real-World Prompt Injection Attacks in AI-Powered CI/CD Pipelines. arXiv:2606.09935. https://arxiv.org/abs/2606.09935

Jiang X, Yang S, Li Z, Liu L, Yu H, Liu Y (2026) ChainCaps: Composition-Safe Tool-Using Agents via Monotonic Capability Attenuation. arXiv:2605.26542. https://arxiv.org/abs/2605.26542

Kapner B, Soceanu C, Petrunin A, Gartner H (2026) Scanning the Harness: Configuration Exposures in AI Coding-Agent Supply Chains. arXiv:2609.07360. https://arxiv.org/abs/2609.07360

Li Z, Li K, Ma B, Xu M, Zhang Y, Cheng X (2025) We Urgently Need Privilege Management in MCP: A Measurement of API Usage in MCP Ecosystems. arXiv:2507.06250. https://arxiv.org/abs/2507.06250

Li Z, Cui J, Chen A, Liao X, Xing L (2026a) What's in Your Agent's Context? Context Privilege Escalation Attacks against AI Agent Harness. arXiv:2609.01222. https://arxiv.org/abs/2609.01222

Li P, Zhang L, Hou J, Wu S, Li S, Kang Z, Zhang X (2026b) A Blind Trust, the Bloody Thrust: When Attacker-Controlled Hook Updates Steer AI Agent Harnesses towards Malicious Behaviors. arXiv:2609.03884. https://arxiv.org/abs/2609.03884

Liu Y, Zhao Y, Lyu Y, Zhang T, Wang H, Lo D (2026) How Agentic AI Coding Assistants Become the Attacker's Shell. arXiv:2605.25871. https://arxiv.org/abs/2605.25871

Luo X, Zhang R, Zhou H, Yolland W, Kedia S, Chen X, Wang H, Garg SK, Meng Y, Chen W, Chang S, Yan H, Liu Y, Kolay S, Singh G, Ma C, Wang W (2026) Written Under Policy, Executed Later: Tool-Written Files and What It Takes to Stop Them. arXiv:2612.30297. https://arxiv.org/abs/2612.30297

Madatha P (2026a) A Deterministic Control Plane for LLM Coding Agents. arXiv:2606.26924. https://arxiv.org/abs/2606.26924

Madatha P (2026b) GitHub Agent-Configuration Prevalence Study: Dataset and Reproduction Scripts. Zenodo. https://doi.org/10.5281/zenodo.20780913

Microsoft Security Response Center (2025) CVE-2025-53773: GitHub Copilot and Visual Studio Remote Code Execution Vulnerability. Microsoft Security Update Guide, 12 August 2025. https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53773

National Vulnerability Database (2025a) CVE-2025-54136. NIST, 2 August 2025. https://nvd.nist.gov/vuln/detail/CVE-2025-54136

National Vulnerability Database (2025b) CVE-2025-54135. NIST, 5 August 2025. https://nvd.nist.gov/vuln/detail/CVE-2025-54135

National Vulnerability Database (2025c) CVE-2025-53773. NIST. https://nvd.nist.gov/vuln/detail/CVE-2025-53773

National Vulnerability Database (2025d) CVE-2025-59536. NIST, 3 October 2025. https://nvd.nist.gov/vuln/detail/CVE-2025-59536

National Vulnerability Database (2026a) CVE-2026-21852. NIST, 21 January 2026. https://nvd.nist.gov/vuln/detail/CVE-2026-21852

National Vulnerability Database (2026b) CVE-2026-33068. NIST, 20 March 2026. https://nvd.nist.gov/vuln/detail/CVE-2026-33068

OWASP Foundation (2026) AI Agent Security Cheat Sheet. OWASP Cheat Sheet Series, commit ef4e12b9, 12 December 2026. https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html

Patel S (2026) Are AI Coding-Agent Instruction Files Being Weaponised? A Census of 1.47 Million Files and a Test of Eight Coding Agents. Preprints 202611.3179.v1. https://doi.org/10.20944/preprints202611.3179.v1

Pidlisnyi T (2026a) Faceted Authority Attenuation: A Product Lattice Model for AI Agent Governance. Zenodo. https://doi.org/10.5281/zenodo.19260072

Pidlisnyi T (2026b) Monotonic Narrowing for Agent Authority: Formal Invariants, Adversarial Testing, and Open Problems for Autonomous AI Systems. SSRN. https://doi.org/10.2139/ssrn.6415678

Red Hat Community AI Tools (2026) harness-eval v8.3.0, commit bf2a315, 18 December 2026. GitHub. https://github.com/redhat-community-ai-tools/harness-eval

Rehberger J (2025) GitHub Copilot Remote Code Execution via Prompt Injection. Embrace The Red, 12 August 2025. https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/

Rundgren A, Jordan B, Erdtman S (2020) JSON Canonicalization Scheme (JCS). RFC 8785, June 2020. https://doi.org/10.17487/RFC8785

Schmotz D, Beurer-Kellner L, Abdelnabi S, Andriushchenko M (2026) Skill-Inject: Measuring Agent Vulnerability to Skill File Attacks. arXiv:2602.20156. https://arxiv.org/abs/2602.20156

Shi T, He J, Wang Z, Li H, Wu L, Guo W, et al. (2026) Progent: Securing AI Agents with Privilege Control. arXiv:2504.11703. https://arxiv.org/abs/2504.11703

Wang Y (2026) Approval Laundering: Systematizing Approval–Execution Binding Failures in AI Coding-Agent Harnesses. arXiv:2609.38983. https://arxiv.org/abs/2609.38983

Yang X, Zhang Y, Liu J, Chen Y, Cao Y, Hooi B, Zhang J (2026) From Approval to Abuse: Privilege Escalation Attacks on Harness-Protected Coding Agents. arXiv:2610.22987. https://arxiv.org/abs/2610.22987

Zhou D (2026b) The Refusal Loop: When Enforcement Undermines Authorization in LLM Agents. arXiv:2612.01151. https://arxiv.org/abs/2612.01151

Zhou H, Zhang X, Zhang H, Zhang H, Zhang M, Yang M (2026a) A First Measurement Study on Authentication Security in Real-World Remote MCP Servers. arXiv:2605.22333. https://arxiv.org/abs/2605.22333

Zhu Z, Huang L, Ji R, Ye M, Zhou Z, Guo H, et al. (2026a) HarnessSecurity-Bench: Do Security Mechanisms Really Protect Coding Agent Harnesses? arXiv:2610.07639. https://arxiv.org/abs/2610.07639

Zhu J, Huang X, Tseng K, Vernik G, Patil SG, Fang V, et al. (2026b) MiniScope: Authorizing Agents with Least-Privilege Permissions. arXiv:2512.11147. https://arxiv.org/abs/2512.11147
