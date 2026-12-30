# Spec Pipeline - Contract-First Harness (v5.3.0)

Token-disciplined Antigravity plugin: `9` commands (`8` project workflow + `1` plugin maintenance), `8` verticals ([verticals.md](references/verticals.md), `<= 2.2 KB`), hybrid CLI compression (`scripts/sp-trim.py` / `rtk`), Context Governor & Auto Context Handoff (`PreInvocation`, [handoff.md](references/handoff.md)), cached `SessionStart` skeleton + Project MCP / heavy-plugin check, per-repo GitHub Issues tracker (`/sp-tasks` via `gh` CLI), opt-in `Parallel: safe` wave runner (`scripts/sp-wave-runner.py` via `run_workflow`) with strict `limits.models` routing, runtime read-only `sp-cold-eyes`, `--mode eval` telemetry + optional `ast-grep`, weekly radar sidecar (`sidecars/sp-radar/sidecar.json`), compact [rules/AGENTS.md](rules/AGENTS.md) (`<= 1.8 KB`), and `23` zero-dep Python scripts.

Full operator manual: [docs/GUIDE.md](docs/GUIDE.md).

## Commands

### Project Workflow (8)

| Command | Role | Purpose | Default Gate |
| :--- | :--- | :--- | :--- |
| `/sp-tasks [init-labels\|list\|get\|add\|update\|import\|close]` | Track | Manage per-repo GitHub Issues via `gh` CLI (standard labels, REST 403 fallback, cross-lang dedup) | `CLOSED` -> `apply` |
| `/sp-discover [scope]` | Understand | Extract `R01..RNN` + `Q01..QNN` ledger, 8-vertical grill, and bootstrap `AGENTS.md`/`DECISIONS.md` if missing | `CLOSED` |
| `/sp-blueprint [scope]` | Specify | Write Contract-Only SSOT (`docs/SPEC.md`, shards, `spec.html`) + ADRs | `OPEN` (`0` `BLOCKER`s) |
| `/sp-plan [scope]` | Slice | Split into vertical stages `## Stage-1 [ ] .. N` (`<= 25` turns, `<= 6` files; single-task `Task: #<N>` when tracked) | `OPEN` (`0` `BLOCKER`s) |
| `/sp-build [stage\|all\|scope]` | Execute | Run 1 wave (`Red -> Green`) or autopilot `[ ]` stages (`/sp-build all`) | `OPEN` (`0` `BLOCKER`s) |
| `/sp-debug [scope]` | Fix | Hypothesis Matrix `H1..Hk` + Sibling Sweep -> failing test -> surgical fix | `CLOSED` -> `apply` |
| `/sp-sync [lens] [scope]` | Audit & Clean | 8-vertical audit & 3-source sync (`4-6` `sp-cold-eyes` units); includes `refactor` lens (`1-2` moves/wave) | `CLOSED` -> `apply` |
| `/sp-ship [scope]` | Release | 7-point release gate, secret/dead-code scan, rollback, E2E, `PLAN.md` cleanup + tracker `--ship` update | `CLOSED` -> `apply` |

### Plugin Maintenance (1)

| Command | Purpose | Default Gate |
| :--- | :--- | :--- |
| `/sp-update [all\|radar\|audit\|tokens\|releases\|eval]` | Run AI-dev radar (`--fetch`, `--mark-checked`), skeptical harness self-audit, live `--check-models` drift check, read-only `--portfolio` report, 30d `guard-state-*.json` pruning, token telemetry (`compare_sessions.py`), `--mode eval` versioned deltas (`eval-history.jsonl`), optional `ast-grep` (`sg`) checks, `sp-verify.py`, and Antigravity release delta vs `config/last-update.json` | `CLOSED` -> `apply` |

### When To Use What

- Tracked single-task feature: `/sp-tasks list` -> `/sp-plan #<N>` -> `/sp-build all` -> `/sp-ship`.
- Manage repo backlog: `/sp-tasks init-labels`, `/sp-tasks add`, `/sp-tasks import`, `/sp-tasks close`.
- New project or unclear task: `/sp-discover` -> `/sp-blueprint` -> `/sp-plan` -> `/sp-build all`.
- Bug or regression: `/sp-debug`.
- Code/spec audit or structural cleanup: `/sp-sync` or `/sp-sync refactor`.
- Before release/merge: `/sp-ship`.
- Inspecting plugin efficiency, bloated chats, or new Antigravity features: `/sp-update`.

## Per-Repo GitHub Issues Tracker (`/sp-tasks`)

Tracks each repository's backlog natively in GitHub Issues via `scripts/sp-tasks.py` and the official `gh` CLI (no external spreadsheet or `tracker.json`, no Projects v2 `project` scope needed). Standard labels: `P0`/`P1`/`P2`, `status:in-progress`/`status:staging`/`status:blocked`, `owner:agent`/`owner:manual`/`owner:client`. Repo is auto-detected from `git remote get-url origin` (override with `Tracker-Repo: owner/repo` in `AGENTS.md`); `--ship` honors `Tracker-Deploy: standard | manual-staging-prod`. Optional `Project-Code: <CODE>` (`^[A-Z][A-Z0-9]{1,7}$`) is parsed via the single SSoT in `scripts/_sp_common.py`, validated by `sp-verify.py`, and surfaced as `code=<CODE>` in `SessionStart` / `sp-tasks.py list` and `"projectCode"` in `sp-tasks.py get`. Every `sp-tasks.py list` row appends `| <url>` (and `get` populates `url`, falling back to `https://github.com/<owner>/<repo>/issues/<N>` when omitted), and chat mentions/triage always format issues as clickable `[#<N>](url)` + short title and concise user-language summary (never bare `#<N>`). Full schema & CLI reference: [docs/GUIDE.md](docs/GUIDE.md#3-per-repo-github-issues-tracker-sp-tasks).

### Project Identity (`Project-Code:`)

| Target | Pattern | Example (`SP`) |
| :--- | :--- | :--- |
| Env vars / Secrets | `<CODE>_<KEY>` | `SP_API_KEY` |
| Services / Buckets | `<code_lc>-<service>` | `sp-radar` |
| Alerts / Calendar | `[<CODE>] <Event>` | `[SP] Release check` |
| Backups / Exports | `<code_lc>_<env>_<date>` | `sp_local_20261229` |

## Context Governor, CLI Compression, Auto Handoff & Radar (`PreInvocation` / `SessionStart`)

Advisory hooks in `scripts/_sp_session_hooks.py` and `scripts/sp-guard.py` (configurable in `config/guard-policy.json`):
- **CLI Compression & Sync Wait:** `PreToolUse.overwrite` wraps whitelisted noisy commands via `rtk` (when on `PATH` and `cliCompressionMode: "hybrid"`) or zero-dependency `scripts/sp-trim.py` (writes full raw logs to `scratch/cmd-logs/`, emits `<= 80` lines / `<= 6144 B`), and raises non-daemon `WaitMsBeforeAsync` to `autoSyncWaitMs` (`10000`).
- **Context Governor & Auto Context Handoff:** silent `< 120K`, two-tier handoff above `120K`: soft `120K - 199K` emits a `user_markdown` notice + 1-time `systemMessage` asking for a proactive ready-to-paste handoff prompt (`enableAutoHandoff: false` omits `systemMessage`), `200K - 399K` (`HIGH`, `contextHighTokens: 200000`) and `>= 400K` or post-`/compact` (`CRITICAL` + read-dedup reset) issue mandatory auto-spawn directives via `scripts/sp-handoff.py` returning `[Title](conversation://<id>)`. With `enableAutoHandoff` (default `true`, `limits.models.handoff: "Orchestrator (Neon)"`), follow [references/handoff.md](references/handoff.md) (`execute` / `pause` modes, `--prompt-file`, `--archive-source`). Models and slug mappings are data-driven via `limits.modelRegistry` (`validDisplayNames`, `handoffSlugMap`), and `sp-handoff.py` preserves full scrubbed `HTTPError` bodies without 200-char truncation.
- **SessionStart Skeleton & Update Reminder:** emits one cached workspace skeleton (`<= 600 B`) for main chats (repo, branch, dirty count, pending `PLAN.md` stages, optional `code=<CODE>`, heavy unused plugin warnings when skills `>= heavyPluginSkillThreshold` / `8`), plus a zero-token `user_markdown` reminder when `last-update.json` is `>= 14` days old (`updateReminderDays: 0` disables) and a zero-token unseen radar badge when `${PLUGIN_DATA}/radar-latest.md` has unseen items.
- **Weekly Radar Sidecar:** `sidecars/sp-radar/sidecar.json` runs a read-only weekly radar (`0 9 * * 1`) with `--fetch` (`sp-update.py --mode radar --fetch --out-file ${PLUGIN_DATA}/radar-latest.md`).

## Project MCP & Pre-Flight Check (`SessionStart`, `PreInvocation`, CLI)

Declares `MCP:` and `Required-Files:` in `AGENTS.md` (plus per-stage `MCP:` overrides in `docs/PLAN.md`), flags heavy unused global plugins (`>= 8` skills, recommending `.agents/plugins.json` `exclude`), surfaces disabled/foreign plugins with `customization://` links, and runs manually via `python3 -B scripts/sp-preflight.py <repo_root>`. Details: [docs/GUIDE.md](docs/GUIDE.md#52-project-mcp--pre-flight-sessionstart-preinvocation-cli).

## Wave Autopilot (`scripts/sp-wave-runner.py`)

Run via `/sp-build all` or `apply all`: parses `[ ]` stages in `docs/PLAN.md`, resolves models strictly from `config/guard-policy.json` `limits.models` (`worker: "Gemini Helium (High)"`, `retry: "Gemini Neon (High)"`, `sync: "Gemini Helium (Medium)"`, `handoff: "Orchestrator (Neon)"`) with zero hidden fallback, runs adjacent `Parallel: safe` stages with strictly disjoint `Target files:` concurrently in `workspace="share"`, verifies via external `sp-verify.py` + `Gate-Full`, commits `wip(<Stage>)` off `main`/`master` unless `--no-commit`, emits `BRIEFING <Stage>:` logs + `stageBriefings`, reports `tokensUsed`, and runs scoped read-only `sp-cold-eyes` (`tools: [read_file, send_message]`; `--no-sync` skips). Full guide: [docs/GUIDE.md](docs/GUIDE.md#6-wave-autopilot--verification-tooling).

## Human Briefing & Smart `Next:` (`references/briefing.md`)

Workflow commands (`/sp-plan`, `/sp-blueprint`, `/sp-build`, `/sp-debug`, `/sp-sync`, `/sp-ship`) include a chat-only plain-language **Human Briefing** (what/why/approach/nuances; override per project with `Explain-Mode: full|brief|off`). Omit `Next:` mid-Q&A; otherwise end with a `<= 4`-line footer (`Next:`, `Run:`, `Also useful now:`, `Model:`), emitting `Chat: NEW CHAT` only when state is persisted (disk/GitHub Issue) or handed off with an explicit anchor, and `Chat: CONTINUE` for chat-only decisions. Format GitHub Issue mentions in Briefings, Triage, and `Next:` as clickable `[#<N>](url)` + short title and concise user-language summary (never bare `#<N>`).

## Scripts & Self-Checks

- **Modules (`23`):** `_sp_audit_tools.py`, `_sp_common.py`, `_sp_context.py`, `_sp_harness_audit.py`, `_sp_radar.py`, `_sp_repomap.py`, `_sp_session_hooks.py`, `_sp_shell.py`, `_sp_symbols.py`, `_sp_tasks_gh.py`, `_sp_update_report.py`, `_sp_wave_prompts.py`, `_sp_waves.py`, `sp-audit-prep.py`, `sp-context.py`, `sp-guard.py`, `sp-handoff.py`, `sp-preflight.py`, `sp-tasks.py`, `sp-trim.py`, `sp-update.py`, `sp-verify.py`, `sp-wave-runner.py`.
- **Self-Check:** `python3 -B -m unittest discover -s tests -p "test_*.py" -v` and `python3 -B scripts/sp-verify.py . --strict-budgets --full-scan`.
- **Tracker CLI check:** `python3 -B scripts/sp-tasks.py --repo <repo_root> list` (and `init-labels`, `get <N>`, `check-dup`, `prepare-add`, `add`, `update`, `import`, `close`).
- **One-shot `/sp-sync` pre-check:** `python3 -B scripts/sp-audit-prep.py digest <repo_root> --lens <lens>`.
- **Plugin radar, audit & telemetry:** `python3 -B scripts/sp-update.py --mode all --latest 20 --fetch` (also `--mode audit`, `--mode radar --mark-checked`, `--mode tokens --latest 20`, `--mode eval --latest 20`, `--check-models`, `--portfolio [--portfolio-roots ...]`, which renders an `Installed` column showing `SYNCED` | `DRIFT(N)` | `MISSING` | `-` from `Local-Deploy:`; automatically prunes `guard-state-*.json` older than `30` days in `${PLUGIN_DATA}`).
- **Local-Deploy drift & operator deploy:** Declare `Local-Deploy: <cmd> -> <target>` in `AGENTS.md` (directory or `<src>:<dest>` file-pair syntax, zero writes/subprocesses in `scripts/_sp_radar.py`). `SessionStart` emits a zero-token drift badge on `DRIFT`/`MISSING`, `--portfolio` reports `Installed`, and `/sp-ship` runs read-only `<Local-Deploy-cmd> --check` without failing `SHIP` or auto-deploying (`SEC-005`). `scripts/deploy-local.sh [--dry-run] [--check] [--rollback]` checks drift (`--check`: exit `0` `SYNCED`, exit `2` `DRIFT`), restores the newest backup (`--rollback`), runs a macOS `uchg` pre-check on `mcp_config.json`, runs `Gate-Full`, retains newest `5` backups in `~/.gemini/antigravity/sp-data/backups/`, syncs with `rsync -av --delete` (excluding `.git`, `.vscode`, `__pycache__`, `.pytest_cache`, `.DS_Store`, `docs/PLAN.md`, `.deploy-meta.json`), and atomically stamps `.deploy-meta.json` (never writes `~/.gemini/config/hooks.json` or `agy-security-guard/`).
