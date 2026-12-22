# Spec Pipeline - Contract-First Harness (v5.0.0)

Token-disciplined Antigravity plugin: `8` commands (`7` project workflow + `1` plugin maintenance), `8` verticals ([verticals.md](references/verticals.md), `<= 2.2 KB`), Context Governor (`PreInvocation`), Project MCP Check (`SessionStart`), wave runner (`scripts/sp-wave-runner.py` via `run_workflow`) with fresh `sp-wave-worker` per stage and token budgeting, compact [rules/AGENTS.md](rules/AGENTS.md) (`<= 1.8 KB`), and `14` zero-dep Python scripts.

## Commands

### Project Workflow (7)

| Command | Role | Purpose | Default Gate |
| :--- | :--- | :--- | :--- |
| `/sp-discover [scope]` | Understand | Extract `R01..RNN` + `Q01..QNN` ledger, 8-vertical grill, and bootstrap `AGENTS.md`/`DECISIONS.md` if missing | `CLOSED` |
| `/sp-blueprint [scope]` | Specify | Write Contract-Only SSOT (`docs/SPEC.md`, shards, `spec.html`) + ADRs | `OPEN` (`0` `BLOCKER`s) |
| `/sp-plan [scope]` | Slice | Split into vertical stages `## Stage-1 [ ] .. N` (`<= 25` turns, `<= 6` files; bootstraps memory/validators if missing) | `OPEN` (`0` `BLOCKER`s) |
| `/sp-build [stage\|all\|scope]` | Execute | Run 1 wave (`Red -> Green`) or autopilot `[ ]` stages (`/sp-build all`) | `OPEN` (`0` `BLOCKER`s) |
| `/sp-debug [scope]` | Fix | Hypothesis Matrix `H1..Hk` + Sibling Sweep -> failing test -> surgical fix | `CLOSED` -> `apply` |
| `/sp-sync [lens] [scope]` | Audit & Clean | 8-vertical audit & 3-source sync (`4-6` `sp-cold-eyes` units); includes `refactor` lens (`1-2` moves/wave) | `CLOSED` -> `apply` |
| `/sp-ship [scope]` | Release | 7-point release gate, secret/dead-code scan, rollback, E2E, `PLAN.md` cleanup | `CLOSED` -> `apply` |

### Plugin Maintenance (1)

| Command | Purpose | Default Gate |
| :--- | :--- | :--- |
| `/sp-update [all\|tokens\|releases]` | Analyze token efficiency (`compare_sessions.py`), run `sp-verify.py`, and check Antigravity release delta vs `config/last-update.json` | `CLOSED` -> `apply` |

### When To Use What

- New project or unclear task: `/sp-discover` -> `/sp-blueprint` -> `/sp-plan` -> `/sp-build all`.
- Bug or regression: `/sp-debug`.
- Code/spec audit or structural cleanup: `/sp-sync` or `/sp-sync refactor`.
- Before release/merge: `/sp-ship`.
- Inspecting plugin efficiency, bloated chats, or new Antigravity features: `/sp-update`.

## Context Governor (`PreInvocation`)

Advisory hook in `scripts/_sp_session_hooks.py` (invoked via `sp-guard.py` on `invocationNum == 0`, zero hard blocks):

- `< 120K`: silent.
- `120K - 249K`: `user_markdown` notice only (`0` model tokens, zero cache loss) showing `X / 500K (pct%)` and suggesting `NEW CHAT` / `/compact`.
- `250K - 399K`: `user_markdown` `HIGH` notice + 1-time debounced `systemMessage` telling the model to finish cleanly and hand off to `NEW CHAT`.
- `>= 400K` or after `/compact`: `CRITICAL` notice + automatic reset of the `reads` dedup log on `CHECKPOINT` so post-compact reads are not flagged as duplicates.

Tune thresholds in `config/guard-policy.json` (or `$PLUGIN_DATA/guard-policy.json`): `contextWindowTokens`, `contextWarnTokens`, `contextHighTokens`, `contextCriticalTokens`, `enableContextNotice`.

## Project MCP & Pre-Flight Check (`SessionStart`, `PreInvocation`, CLI)

Runs automatically once per new main session (`SessionStart`) and before `/sp-build`, `/sp-sync`, `/sp-ship`, `/sp-debug`, or `/sp-plan` commands (`PreInvocation`, completely silent when ready, zero model tokens when only `user_markdown` is emitted). Declare requirements in a project's `AGENTS.md` (and optional per-stage `MCP:` overrides inside `docs/PLAN.md`):

```markdown
MCP: site-db, site-api
Required-Files: .env.local, config/local.json
```

Supported labels: `MCP:`, `Project-MCP:`, `Required-MCP:`, `MCP-Plugins:` and `Required-Files:`, `Preflight-Files:`, `Required-Configs:` (existence check only; contents are never read). Disabled required plugins and enabled foreign plugins (excluding `globalMcpAllowlist`, default `["cloudflare", "gsheets"]`) are surfaced with direct `[name](customization://<dir>)` links.

Manual check: `python3 -B scripts/sp-preflight.py <repo_root> [--stage Stage-N] [--strict]`.

Note: Antigravity plugin toggles and OAuth sign-in cannot be flipped automatically by hooks; Pre-Flight surfaces direct `customization://` links (and for marketplace plugins like `cloudflare`/`gsheets`, sign-in can be checked via `list_plugin_accounts`).

## Wave Autopilot (`scripts/sp-wave-runner.py`)

Run via `/sp-build all` or `apply all` (after `/sp-sync` or `/sp-sync refactor`):
1. **Fresh Worker (`<= 25` turns):** Parses `[ ]` stages in `docs/PLAN.md`; runs [agents/sp-wave-worker.md](agents/sp-wave-worker.md) with fast targeted tests only.
2. **External Gate & Auto-`[x]`:** Runs `sp-verify.py` + `Gate-Full` (`gate_timeout=120`s default, deferring E2E to `/sp-ship`), marks `[x]` only after the gate passes, retries once with `retry_model` (`"pro"` when `worker_model="flash"`, else `worker_model`), and halts on repeat failure or `BLOCKER`.
3. **WIP Commits, Token Budget & Final Sync:** Commits `wip(<Stage>)` off `main`/`master` (no `git push`), reports `tokensUsed` when `tokens_used()` is provided (optional `max_tokens` / `max_seconds` via `with_budget`), then runs scoped read-only `sp-cold-eyes` (`sync_model="flash"` default; skipped for tiny deltas `<=2 files, <80 lines`).

Flags: `--model flash|pro|inherit`, `--no-commit`, `--no-sync`.

## Scripts & Self-Checks

- **Modules (`14`):** `_sp_audit_tools.py`, `_sp_common.py`, `_sp_context.py`, `_sp_repomap.py`, `_sp_session_hooks.py`, `_sp_symbols.py`, `_sp_waves.py`, `sp-audit-prep.py`, `sp-context.py`, `sp-guard.py`, `sp-preflight.py`, `sp-update.py`, `sp-verify.py`, `sp-wave-runner.py`.
- **Self-Check:** `python3 -B -m unittest discover -s tests -p "test_*.py" -v` and `python3 -B scripts/sp-verify.py . --strict-budgets --full-scan`.
- **One-shot `/sp-sync` pre-check:** `python3 -B scripts/sp-audit-prep.py digest <repo_root> --lens <lens>`.
- **Plugin telemetry:** `python3 -B scripts/sp-update.py --mode tokens --latest 20`.
