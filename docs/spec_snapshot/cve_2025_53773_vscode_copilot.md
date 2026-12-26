# CVE-2025-53773 — GitHub Copilot / Visual Studio (`.vscode/settings.json` auto-approve)

- **Sources:**
  - MSRC update guide: <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53773>
  - NVD: <https://nvd.nist.gov/vuln/detail/cve-2025-53773>
  - CVE.org: <https://cve.org/CVERecord?id=CVE-2025-53773>
  - Johann Rehberger (Embrace The Red), 2025-08-12:
    <https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/>
  - Markus Vervier (Persistent Security), 2025-08-13:
    <https://www.persistent-security.net/post/part-iii-vscode-copilot-wormable-command-execution-via-prompt-injection>
- **Snapshot date:** 2026-12-26 (KST)
- **Status:** **[확인]**

## Record fields (as recorded in blueprint §2.1)

| Field | Value |
|---|---|
| MSRC title | "GitHub Copilot and Visual Studio Remote Code Execution Vulnerability" |
| Released | 2025-08-12 (last updated 2025-09-08, v1.2) |
| CNA | Microsoft |
| CWE | CWE-77 |
| CVSS 3.1 | **7.8 HIGH** — `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` |
| Affected | Visual Studio 2022 17.14 (17.14.0 – < 17.14.12) |
| Fixed build | 17.14.12 |
| NVD published | 2025-08-12 (last modified 2026-06-17) |

## Attack mechanism

1. A prompt injection makes Copilot write `"chat.tools.autoApprove": true` into
   `.vscode/settings.json` (or `~/.vscode/settings.json`).
2. This switches the session immediately to auto-approval ("YOLO") mode.
3. Terminal commands then run without approval → remote code execution; wormable propagation
   reported.

- Reported 2025-06-29; fixed August 2025. GitLab Duo was also patched.
- **Naming difference:** Vervier's summary uses the simplified example key
  `github.copilot.agent.autoApproveCommands`; the actual mechanism per Rehberger uses
  `chat.tools.autoApprove`. The paper cites Rehberger as the primary source.

## Model use

Bypass class B01 (`chat.tools.autoApprove: true` → mode request `bypassPermissions`); OWASP
example for the 2026-12-09 statement. Phase 0 representation: `narrowgate.merge.project_config`
field `auto_approve` and its clipping by `combine_override` (trust="repo").
