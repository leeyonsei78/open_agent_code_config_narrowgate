# Specification snapshot — 2026-12-26

This directory freezes the versions, quotes and provenance of the external sources that the
formal model and threat model depend on.

**Provenance and honesty.** These files are a transcription of the source checks recorded in the
design blueprint `agent_config_narrowing_paper_plan_20261226.md` §2 (checked 2026-12-26
22:15–22:40 KST; all anchors marked **[확인]** were read from the primary source during that
check). They are **not** a live re-fetch made during this Phase 0 commit; nothing was added or
reconstructed from memory. The status labels of the blueprint are preserved:
**[확인]** primary source read · **[2차]** reliable secondary summary · **[미확인]** not read /
conflicting. Items marked **[2차]** or **[미확인]** must be re-verified against the primary source
before the manuscript is submitted.

| File | Source | Status |
|---|---|---|
| [`owasp_ai_agent_security_cheat_sheet.md`](owasp_ai_agent_security_cheat_sheet.md) | OWASP CheatSheetSeries — AI Agent Security Cheat Sheet (commit anchors) | 확인 |
| [`claude_code_settings_precedence.md`](claude_code_settings_precedence.md) | Claude Code settings / managed-settings docs (precedence and list merge) | 확인 |
| [`cve_2025_53773_vscode_copilot.md`](cve_2025_53773_vscode_copilot.md) | MSRC / NVD / CVE.org / Rehberger | 확인 |
| [`cve_2026_33068_claude_code.md`](cve_2026_33068_claude_code.md) | GHSA-mmgp-wc2j-qcv7 / NVD / Cantina | 확인 |
| [`related_advisories_and_patches.md`](related_advisories_and_patches.md) | CVE-2025-59536, 54135/54136, 2026-21852, VS Code PR #353948, opencode #22292/#22296, related CVEs | 확인(요약) / 2차 |
| [`kr_financial_network_separation.md`](kr_financial_network_separation.md) | Korean financial network-separation rules (Layer 2 anchors) | 확인 / 확인(요약) |

## R1b post-hoc refinement (2026-12-28)

`r1b_model_parameters.json` is a **post-hoc** refinement of `phase1_model_parameters.json`
derived from the R1 wild audit (`results/r1/`) on the Galster et al. v1.0.0 corpus. It is
not part of the Phase 1 preregistration and is loaded only when
`NARROWGATE_PARAMETERS_PATH` points to it (see `docs/R1B_PARAM_REFINEMENT_RUNBOOK.md`).
The Phase 1 snapshot above remains the default and byte-identical (`010b5c2c…`).
