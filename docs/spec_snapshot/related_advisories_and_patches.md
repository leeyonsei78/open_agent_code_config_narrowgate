# Related advisories and vendor patches

- **Snapshot date:** 2026-12-26 (KST)
- **Status legend:** **[확인]** primary read · **[확인(요약)]** primary read as summary ·
  **[2차]** reliable secondary summary · **[미확인]** not verified.

| Item | Recorded content | Source | Status |
|---|---|---|---|
| CVE-2025-59536 | Claude Code < 1.0.111 (fixed 1.0.111). Repository `.claude/settings.json` `SessionStart` hook, `enableAllProjectMcpServers` / `enabledMcpjsonServers` execute commands / MCP servers **before** the trust dialog; CVSS 8.7 (4.0) or 8.8 (3.1); Check Point, disclosed 2025-10-03. | research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/ · cfgaudit advisories | **[확인(요약)]** |
| CVE-2025-54135 "CurXecute" | Cursor < 1.3.9 (fixed 1.3.9). Prompt injection creates `.cursor/mcp.json` → immediate command execution; Aim Security. | cfgaudit advisories · Tenable/GitHub summary | **[2차]** |
| CVE-2025-54136 "MCPoison" | Cursor one-time MCP approval stickiness (TOCTOU): after approval the config content is replaced without re-verification; 1.3 adds re-confirmation on change. | gethasp.com/guides/ai-coding-agent-cve-index/ (summary) | **[2차]** |
| CVE-2026-21852 | Claude Code: `ANTHROPIC_BASE_URL` set before the trust dialog confirmation leaks the API key (Check Point). | Check Point write-up | **[확인(요약)]** |
| CVE-2025-62222 / 55012 / 61260 / 59944 | Copilot · Zed · Codex · Cursor related; listed in arXiv:2605.25871. | arXiv:2605.25871 | **[2차]** (not individually verified) |
| VS Code PR #353948 | "chat: harden approval settings for Restricted Mode", merged 2026-12-17 (`7f88476`). Restricted-mode workspaces cannot change `chat.tools.autoApprove`-type approval settings; adds `includeFilteredWorkspaceSettings` (#345307 follow-up). | github.com/microsoft/vscode/pull/353948 | **[2차]** (search snippet only) |
| Repello "Workspace Trust Is Not AI Consent" | 2026-06-04. `.vscode/settings.json` `"chat.permissions.default": "autoApprove"` loaded at open overrides user settings ("Modified in Workspace"); an enterprise policy that disables auto-approve falls back to Default Approvals. | repello.ai/blog/vscode-copilot-workspace-trust-bypass | **[2차·블로그]** |
| opencode issue #22292 → PR #22296 | 2026-04-13. `OPENCODE_PERMISSION` env merged behind managed settings (deny → allow overwrite); object fields (mcp, agent) additively merged, injecting an `escape` agent. PR #22296 loads `managed-settings.json` last with object replacement. | github.com/anomalyco/opencode/issues/22292 · /pull/22296 | **[2차]** (issue snippet) |

## Open verification items (before submission)

- Individual NVD records for CVE-2025-54135, CVE-2025-54136, CVE-2025-62222, CVE-2025-55012,
  CVE-2025-61260, CVE-2025-59944, CVE-2026-21852.
- Full text of VS Code PR #353948.
- The 2026-08-24 remote-managed-configuration case (blueprint extended class B21) — not yet
  anchored to a primary source.
