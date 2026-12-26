# OWASP AI Agent Security Cheat Sheet — commit anchors

- **Source:** OWASP CheatSheetSeries
  - <https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html>
  - <https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/AI_Agent_Security_Cheat_Sheet.md>
  - GitHub Commits API
- **Snapshot date:** 2026-12-26 (KST)
- **Status:** **[확인]** (primary page + raw markdown + commits API, recorded in blueprint §2.1)

## Commit anchors

| Date | Commit | PR | Content |
|---|---|---|---|
| 2025-12-17 | `76a8aff8` | #1926 | First commit of the cheat sheet |
| 2026-11-26 | `4395341e` | #3022 | "Running Git in Repository-Controlled Workspaces" section (`core.fsmonitor`, `diff.external`, `textconv`, filter driver `clean/smudge/process`, nested bare repo) |
| **2026-12-09** | **`ef4e12b9`** | **#3106** | **Added the two statements below together with the CVE-2025-53773 and CVE-2026-33068 examples** |
| 2026-12-26 | `e26f3cfd` | #3331 | Latest commit at check time (AISVS-based); 22 commits in total |

## Quoted statements added in `ef4e12b9` (#3106)

1. > "Grant or widen tool permissions, allowlists, and auto-approval only through user- or administrator-controlled configuration that the agent cannot write, such as user settings or managed policy."

   accompanied by the **CVE-2025-53773** example.

2. > "Treat agent configuration stored in the project or workspace, such as settings files committed to a repository, as untrusted: it may narrow tool permissions, but must not widen them, change the permission mode, or take effect before the user trusts the workspace."

   accompanied by the **CVE-2026-33068** example.

## Why it matters for this work

The principle "repository configuration may narrow only" is now documented consensus (as prose).
What is missing — and what this paper supplies — is the formal semantics (which combine operators
narrow), sound semantics under parser ambiguity, content-bound re-verification, and an evaluated
gate with an admission contract for trust boundaries.
