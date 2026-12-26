# CVE-2026-33068 — Claude Code (`permissions.defaultMode: bypassPermissions` before trust)

- **Sources:**
  - GitHub Advisory Database: <https://github.com/advisories/GHSA-MMGP-WC2J-QCV7>
  - NVD: <https://nvd.nist.gov/vuln/detail/cve-2026-33068>
  - Cantina: <https://cantina.security/blog/cantina-claude-code-cve>
- **Snapshot date:** 2026-12-26 (KST)
- **Status:** **[확인]**

## Record fields (as recorded in blueprint §2.1)

| Field | Value |
|---|---|
| Advisory | GHSA-mmgp-wc2j-qcv7 — 2026-03-18 (updated 2026-03-20) |
| NVD published | 2026-03-20 |
| CNA | GitHub |
| Package | `@anthropic-ai/claude-code` (npm) |
| Affected / fixed | < 2.1.53 → fixed in **2.1.53** |
| CWE | CWE-807 |
| CVSS 4.0 | **7.7 HIGH** — `CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| NVD CVSS 3.1 | 8.8 |
| Reporter credit | `hackerone.com/cantina_xyz` (Cantina) |

## Attack mechanism

Claude Code interpreted `permissions.defaultMode: bypassPermissions` from the
repository-controlled `.claude/settings.json` **before** deciding whether to show the workspace
trust dialog → the trust dialog was skipped → the session entered the relaxed permission mode
without user consent.

## Discrepancies recorded (to be footnoted in the manuscript)

- The Cantina blog states a 2026-03-25 disclosure date; the manuscript uses the GHSA/NVD dates.
- A Snyk aggregation says "upgrade to 2.1.80+"; the GHSA original states 2.1.53 — the paper cites
  the GHSA version.

## Model use

Bypass class B01 and the "no effect before trust" requirement; OWASP example for the 2026-12-09
statement; the ordering defect is the same structure blocked by Definition 4.3 / Theorem 4
(content-bound gate applied before the workspace is trusted).
