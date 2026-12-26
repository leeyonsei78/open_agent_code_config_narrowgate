# Claude Code settings — precedence and list merge

- **Source:** Claude Code documentation
  - <https://code.claude.com/docs/en/settings>
  - <https://code.claude.com/docs/en/managed-settings>
- **Snapshot date:** 2026-12-26 (KST)
- **Status:** **[확인]** (official documentation, recorded in blueprint §2.2)

## As recorded in the blueprint

- **Precedence:** Managed > CLI (`--settings`) > Project local > Shared project > User.
- **List keys** (`permissions.allow` etc.) are **merged by union**.
- **`env`** is not a precedence chain; there is a per-key-pair rule (shell variable vs setting key).
- Some security-sensitive keys are exceptions where "the stricter value of the lower layer" is
  adopted.
- From **v2.1.242+**, `managedSourcesBehavior: "merge"`: lists union, locks strictest, restriction
  allowlists take-whole (vs `first-wins` default).

## Formal use

These are the observed key kinds of `docs/FORMAL_MODEL.md` § 3 (kinds 1–7):

| Key kind | Observed behaviour |
|---|---|
| scalar override | higher-precedence source value wins (`permissions.defaultMode`, `model`) |
| list union | `permissions.allow`, `hooks`, `deniedMcpServers` |
| lock (strictest) | `allowManagedHooksOnly`, `permissions.disableBypassPermissionsMode` |
| restriction allowlist (take-whole) | `availableModels`, `allowedMcpServers` |
| provided MCP servers (name union, same name → higher source) | `managedMcpServers` |
| env pair | `env`, `ANTHROPIC_*` vs config keys |
| stricter-lower-value exception | security-sensitive keys |

## Phase 0 limits

The exact mode enumeration, alias mapping (`chat.permissions.default: autoApprove` → `auto`) and
the full key registry are modelling parameters in `narrowgate.lattice.MODE_CHAIN` /
`narrowgate.merge.MODE_ALIASES` / `narrowgate.merge.project_config`. Phase 1 derives them from
this snapshot and extends the parser set (TOML for `.codex/config.toml`, etc.).
