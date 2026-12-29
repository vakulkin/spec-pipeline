# Specification: spec-pipeline v5.3.0

Contract-only specification for the zero-dependency Antigravity harness plugin `spec-pipeline`.
Every claim describes the affirmative current state in active voice.

## 1. Governor Hooks, CLI Compression, and Agent Boundaries

### Business Rules

- **`BR-001`** — `sp-guard.py` `PreToolUse` must rewrite whitelisted `run_command` calls through `overwrite.CommandLine` when `enableCliCompression` is `true` and `cliCompressionMode` is not `"off"`.
  - **Acceptance:** `INT/PERF [UNIT][INT]` Mock `PreToolUse` payload with `git status` returns `decision="allow"` and non-empty `overwrite.CommandLine`; setting `enableCliCompression=false` omits `overwrite.CommandLine`.
- **`BR-002`** — If `rtk` exists on `PATH`, `cliCompressionMode` is `"hybrid"`, and the command matches the `rtk` whitelist (`git status`, `git diff`, `git log`, `pytest`, `npm test`, `vitest`, `jest`, `cargo test`, `ls`, `docker ps`), `sp-guard.py` must rewrite `CommandLine` to `rtk <cmd>`.
  - **Acceptance:** `INT/PERF [UNIT]` With a stub `rtk` on `PATH`, `PreToolUse` rewrites `git diff --stat` to `rtk git diff --stat`.
- **`BR-003`** — If `rtk` is unavailable, `cliCompressionMode` is `"trim"`, or a whitelisted command is outside the `rtk` whitelist, `sp-guard.py` must wrap `CommandLine` with `scripts/sp-trim.py`.
  - **Acceptance:** `INT/PERF [UNIT][INT]` With no `rtk` on `PATH`, `PreToolUse` rewrites `python3 -B -m unittest` to invoke `scripts/sp-trim.py --log-dir <artifactDir>/scratch/cmd-logs -- <cmd>`.
- **`BR-004`** — `scripts/sp-trim.py` must preserve the child exit code, write full raw stdout and stderr to `--log-dir`, and emit a bounded summary (`<= 80` lines and `<= 6144` bytes) with the log path.
  - **Acceptance:** `INT/DAT/PERF [UNIT][INT]` Wrapping a script that prints 300 lines and exits `7` exits `7`, saves all 300 lines to `--log-dir`, and prints `<= 80` lines referencing the saved log path.
- **`BR-005`** — `sp-guard.py` `PreToolUse` must set `overwrite.WaitMsBeforeAsync` to `autoSyncWaitMs` (`10000`) for non-daemon `run_command` calls when `WaitMsBeforeAsync` is omitted or below `autoSyncWaitMs`.
  - **Acceptance:** `INT/PERF [UNIT]` Non-daemon `run_command` with `WaitMsBeforeAsync=5000` returns `overwrite.WaitMsBeforeAsync=10000`; `IsDaemon=true` leaves `WaitMsBeforeAsync` unchanged.
- **`BR-006`** — `agents/sp-cold-eyes.md` frontmatter must declare `tools: [read_file, send_message]` to enforce runtime read-only isolation and drop unused tool schemas.
  - **Acceptance:** `ARC/SEC/PERF [UNIT]` Frontmatter parser confirms `sp-cold-eyes.md` lists exactly `read_file` and `send_message`, with zero write or shell tools.
- **`BR-007`** — `SessionStart` must inject one cached workspace skeleton (`<= 600 B`) with repo, branch, dirty count, pending stages, optional `code=<CODE>`, heavy plugins, unseen radar badge, and `Local-Deploy:` drift badge.
  - **Acceptance:** `INT/PERF [UNIT][INT]` Main-session `SessionStart` payload emits a single `systemMessage` under `600 B` containing those fields and zero-token `user_markdown` badges when `${PLUGIN_DATA}/radar-latest.md` holds unseen items or `Local-Deploy:` reports `DRIFT`/`MISSING`; subagent and worker payloads emit `{}`.

### Interfaces

- **`API-001`** — `config/guard-policy.json` `limits` defines `enableCliCompression` (`bool`, default `true`), `cliCompressionMode` (`"hybrid"` | `"trim"` | `"off"`, default `"hybrid"`), `autoSyncWaitMs` (`int`, default `10000`), and `heavyPluginSkillThreshold` (`int`, default `8`).
- **`API-002`** — `scripts/sp-trim.py` accepts `--log-dir <path> [--max-lines 80] [--max-bytes 6144] -- <command...>` and exits with the child process status code.

## 2. Strict Model Routing, Parallel Waves, Audit, and Evals

### Business Rules

- **`BR-008`** — `sp-wave-runner.py` and `sp-handoff.py` must read models and `limits.modelRegistry` from `config/guard-policy.json` and fail fast without hidden fallback.
  - **Acceptance:** `ARC/INT [UNIT][INT]` Empty or unknown `limits.models` or `limits.modelRegistry` entries raise an explicit error naming `limits.models` rather than substituting `flash` or `pro`.
- **`BR-009`** — `sp-wave-runner.py` must run adjacent `[ ]` stages concurrently in `workspace="share"` only when every stage in the batch declares `Parallel: safe` and has strictly disjoint `Target files:`.
  - **Acceptance:** `ARC/DAT/INT [UNIT][INT]` Two adjacent `Parallel: safe` stages with disjoint `Target files:` group into one concurrent batch; overlapping files split them into separate batches.
- **`BR-010`** — `sp-wave-runner.py` must run stages without `Parallel: safe` or with overlapping `Target files:` sequentially and must run `Gate-Full` after integrating each parallel batch.
  - **Acceptance:** `ARC/TST [UNIT][INT]` Stage lacking `Parallel: safe` runs alone in sequential mode, and batch integration executes `Gate-Full` before marking stages `[x]`.
- **`BR-011`** — `_sp_harness_audit.py` and `sp-preflight.py` must report installed global plugins exposing `>= heavyPluginSkillThreshold` (`8`) skills whose workspace markers are absent and recommend `.agents/plugins.json` `exclude`.
  - **Acceptance:** `ARC/PERF [UNIT][INT]` Fixture with a 10-skill global plugin and no matching workspace config emits a `WARN` naming the plugin and `.agents/plugins.json`.
- **`BR-012`** — `_sp_harness_audit.py` must validate `.agents/rules/*.md` frontmatter (`globs` or `trigger: model_decision`) and enforce the `24 KB` per-file cap.
  - **Acceptance:** `ARC/PERF [UNIT]` Valid rule file passes; oversized (`> 24000 B`) or malformed rule frontmatter produces `WARN` or `FAIL` with the rule filename.
- **`BR-013`** — `sp-update.py --mode eval` must append versioned telemetry snapshots to `${PLUGIN_DATA}/eval-history.jsonl` and print delta metrics (`tokens/task`, `Cold%`, `msC%`, `avgTurns`, `retries`) against the previous version.
  - **Acceptance:** `DAT/PERF [UNIT][INT]` Two consecutive `--mode eval` runs against temp `--data-dir` produce two JSONL lines and delta rows without modifying `config/last-update.json`.
- **`BR-014`** — `_sp_audit_tools.py` and `sp-context.py` must detect optional `sg` (`ast-grep`) on `PATH`, run scoped AST checks when present, and succeed without error when absent.
  - **Acceptance:** `INT/ARC [UNIT]` Tool detector includes `sg` when stubbed on `PATH` and omits `sg` cleanly when absent.
- **`BR-015`** — `_sp_radar.py` and `sp-update.py` must resolve `pluginVersion` from `plugin.json` and refresh stale `pluginVersion` values on `--mark-checked`.
  - **Acceptance:** `DAT/ARC [UNIT]` Given an existing state file with `pluginVersion="5.0.0"` and `plugin.json` at `"5.2.0"`, `--mark-checked` writes `"5.2.0"`.
- **`BR-016`** — `sp-handoff.py` must catch only `(OSError, ValueError)` when reading `HTTPError` bodies and emit the full scrubbed error without 200-char truncation.
  - **Acceptance:** `ARC/SEC [UNIT]` Static inspection confirms no broad `except Exception:` in `sp-handoff.py`; unit test with a 400-char `HTTPError` body preserves full text while scrubbing CSRF tokens.

### Interfaces

- **`API-003`** — `config/guard-policy.json` defines `limits.models` (`worker`, `retry`, `sync`, `handoff`), data-driven `limits.modelRegistry` (`validDisplayNames`, `handoffSlugMap`), and `contextHighTokens` default `200000`.
- **`API-004`** — `sidecars/sp-radar/sidecar.json` declares `"builtin": "schedule"`, `"restart_policy": "always"`, cron `"0 9 * * 1"`, executing read-only `sp-update.py --mode radar --fetch --out-file ${PLUGIN_DATA}/radar-latest.md`.
- **`API-005`** — `docs/GUIDE.md` documents `/schedule` weekly radar setup, Antigravity UI efficiency controls (`Orchestrator (Neon)`, thinking levels, `@` mentions, Project Allowlists, `.agents/plugins.json`), and `/sp-plan` + `Orchestrator` coordination.

## 3. Lazy MCP App Dashboard (`ui://spec-pipeline/dashboard`)

### Interfaces and UI Contracts

- **`API-006`** — `mcp_config.json` registers one lazy stdio server (`"eager": false`) launching `python3 -B ${PLUGIN_ROOT}/scripts/sp-mcp-dashboard.py --data-dir ${PLUGIN_DATA}` with zero third-party packages.
- **`API-007`** — `sp-mcp-dashboard.py` exposes `sp_open_dashboard` with all arguments optional, `_meta.ui.resourceUri` set to `"ui://spec-pipeline/dashboard.html"`, and `aux_pane` plus `global` entrypoints titled `"Spec Pipeline"`, returning compact `content` and `structuredContent`.
- **`API-008`** — `sp-mcp-dashboard.py` exposes app-only `sp_refresh_dashboard` with `_meta.ui.visibility` set to `["app"]` so the UI refreshes state without model turns.
- **`UI-001`** — `ui://spec-pipeline/dashboard.html` serves a self-contained HTML document (`text/html;profile=mcp-app`, `<= 100 KB`) showing `PLAN.md` stage progress, `sp-verify` status, `msC%`/`Cold%` telemetry, eval deltas, and unused heavy plugin warnings.
- **`UI-002`** — The dashboard applies host `theme` and `--color-*` / `--font-sans` CSS variables via SEP-1865 `postMessage` handshake with light and dark fallback values.
- **`UI-003`** — The dashboard calls `sp_refresh_dashboard` via `tools/call` on user refresh and stays functional on both `aux_pane` and `global` views.
- **`UI-004`** — The dashboard complies with default CSP `default-src 'none'` using inline styles and scripts with zero external asset or network fetches.

## 4. Model Lifecycle, Project Identity, Maintenance & Local Deploy

### Business Rules

- **`BR-017`** — `sp-handoff.py` must resolve `limits.models.handoff` or `--model` via `limits.modelRegistry.handoffSlugMap` to a valid `CreateConversation` slug or tier alias before sending.
  - **Acceptance:** `INT/ARC [UNIT][INT]` Mock Connect server receives the mapped API slug for `"Orchestrator (Neon)"`, and unmapped display names fail fast with zero fallback.
- **`BR-018`** — `sp-update.py` (`--mode audit` or `--check-models`) must compare `limits.models` and `limits.modelRegistry` against live `CreateConversation` available models when reachable and flag drift.
  - **Acceptance:** `INT/ARC [UNIT]` Stubbed `CreateConversation` error listing available models reports exact stale or missing configured entries and skips cleanly when the server is unreachable.
- **`BR-019`** — `PreInvocation` Context Governor must escalate to `HIGH` auto-handoff at `contextHighTokens` (`200000`), keeping soft window `120K-199K` and `CRITICAL` at `400000`.
  - **Acceptance:** `PERF/INT [UNIT]` Transcript at `205K` tokens triggers `HIGH` auto-handoff notice; transcript at `195K` emits only the soft `user_markdown` notice.
- **`BR-020`** — `scripts/_sp_common.py` must expose the single SSoT `Project-Code:` parser validating `^[A-Z][A-Z0-9]{1,7}$` from `AGENTS.md`.
  - **Acceptance:** `ARC/DAT [UNIT]` Parser accepts `"SP"`, `"PMOTK"`, and `"AGYG"` and rejects lowercase, spaces, leading digits, and `> 8` character values.
- **`BR-021`** — `sp-verify.py` must fail on invalid `Project-Code:` in `AGENTS.md`; `sp-tasks.py` must emit `code=<CODE>` in `list` headers and `projectCode` in `get` JSON.
  - **Acceptance:** `INT/DAT [UNIT][INT]` Fixture with `Project-Code: bad-code` fails `sp-verify.py`; valid `Project-Code: SP` appears in `sp-tasks.py list` header and `get` JSON output.
- **`BR-022`** — `sp-update.py` must prune `guard-state-*.json` files older than `30` days in `${PLUGIN_DATA}` and support read-only `--portfolio` checks including the `Installed` drift column (`SYNCED` | `DRIFT(N)` | `MISSING` | `-`).
  - **Acceptance:** `DAT/ARC [UNIT]` Temp `${PLUGIN_DATA}` test deletes `40`-day-old state files while preserving fresh files; `--portfolio` reports `Project-Code:`, `Tracker-Deploy:`, `Installed`, gates, and `PLAN.md` status without edits.
- **`BR-023`** — `scripts/deploy-local.sh` must support `--dry-run`, `--check` (read-only exit `0` `SYNCED` / `2` `DRIFT`), and `--rollback`, abort when macOS `uchg` is set on `mcp_config.json`, run `Gate-Full`, keep the newest `5` backups in `~/.gemini/antigravity/sp-data/backups/`, sync with `rsync -av --delete` exclusions, and write `.deploy-meta.json` atomically.
  - **Acceptance:** `INT/SEC [UNIT]` Tests verify `--check` exit codes with zero writes, `--rollback` restore, pre-rsync `uchg` abort with `chflags nouchg` hint, `5`-backup retention, `.deploy-meta.json` stamp excluded from `rsync`/`--check`, and required excludes (`.git`, `.vscode`, `__pycache__`, `.pytest_cache`, `.DS_Store`, `docs/PLAN.md`, `.deploy-meta.json`).
- **`BR-024`** — `scripts/_sp_radar.py` must provide the single read-only `Local-Deploy:` parser/drift detector (`dir` and `pairs` modes, zero writes, zero subprocesses) shared by `SessionStart` badges and `--portfolio` `Installed`; `/sp-ship` must run read-only `<Local-Deploy-cmd> --check` and report `Installed: SYNCED | DRIFT(N)` plus operator deploy/verify commands without failing `SHIP` or auto-deploying.
  - **Acceptance:** `ARC/INT/SEC [UNIT][INT]` Parser handles directory and file-pair modes, ignores fenced blocks, rejects relative traversal, reports `SYNCED`/`DRIFT(N)`/`MISSING`, and `skills/sp-ship/SKILL.md` specifies `--check` with zero auto-deploy (`SEC-005`).
- **`BR-025`** — Workflow replies must omit `Next:` mid-Q&A and otherwise emit `<= 4` lines (`Next:`, `Run:`, `Also useful now:`, `Model:`), emitting `Chat: NEW CHAT` only when state is persisted on disk/GitHub Issues or handed off with an explicit anchor, and `Chat: CONTINUE` otherwise.
  - **Acceptance:** `ARC/INT [UNIT]` `rules/AGENTS.md`, `references/briefing.md`, `README.md`, `docs/GUIDE.md`, and `skills/sp-ship/SKILL.md` enforce the identical `Next:` persistence contract.

### Interfaces

- **`API-009`** — `AGENTS.md` supports optional `Project-Code: <CODE>`; `docs/GUIDE.md` and `README.md` define naming patterns `<CODE>_<KEY>`, `<code_lc>-<service>`, `[<CODE>] <Event>`, and `<code_lc>_<env>_<date>`.
- **`API-010`** — `skills/sp-discover/SKILL.md` includes `Project-Code:` in `AGENTS.md` bootstrap previews; `skills/sp-update/SKILL.md` documents `--mode eval`, `--check-models`, and `--portfolio`.

## 5. Invariants, Security, and Non-Goals

### Invariants

- **`INV-001`** — Every Python script in `scripts/` must remain `<= 800 LOC` and import only Python standard library modules.
  - **Acceptance:** `ARC/TST [UNIT]` Script scan asserts every `scripts/*.py` file is `<= 800` lines and `sp-verify.py --strict-budgets --full-scan` passes.
- **`INV-002`** — `rules/AGENTS.md` must remain `<= 1800 B` and `skills/` must contain exactly `9` slash commands.
  - **Acceptance:** `ARC/PERF [UNIT]` `TestPluginMetaAndCohesion` verifies byte size `<= 1800` for `rules/AGENTS.md` and the exact 9-skill directory set.
- **`INV-003`** — `PreToolUse.overwrite` must skip rewriting commands that contain shell pipes, redirections, subshells, heredocs, command substitutions, or mutating commands.
  - **Acceptance:** `SEC/INT [UNIT]` Commands containing `|`, `>`, `$(`, `&&`, or `git commit` return `decision="allow"` without `overwrite.CommandLine`.
- **`INV-004`** — All `hooks.json` handlers must declare timeout `<= 30s` and fail open on internal hook error.
  - **Acceptance:** `ARC/SEC [UNIT]` `_sp_harness_audit.py` reports `hooks-hygiene: PASS` and malformed stdin exits `0` with `{"decision": "allow"}`.

### Security

- **`SEC-001`** — `sp-guard.py`, `sp-trim.py`, `sp-mcp-dashboard.py`, and `sidecars/sp-radar/sidecar.json` must never write inside `~/.gemini/config/plugins/spec-pipeline/`.
  - **Acceptance:** `SEC [UNIT][INT]` Runtime path checks confirm mutable writes target only `--log-dir`, `artifactDirectoryPath/scratch/`, or `${PLUGIN_DATA}`.
- **`SEC-002`** — `sp-mcp-dashboard.py` tools must remain strictly read-only, must never run shell mutations, and must never emit `ANTIGRAVITY_CSRF_TOKEN`.
  - **Acceptance:** `SEC [UNIT][INT]` Calling `sp_open_dashboard` and `sp_refresh_dashboard` with a synthetic `ANTIGRAVITY_CSRF_TOKEN` in env leaves the workspace unchanged and omits the token from stdout and stderr.
- **`SEC-003`** — `sidecars/sp-radar/sidecar.json` must never declare `write_file` or repository-mutating `agent_permissions` grants.
  - **Acceptance:** `SEC [UNIT]` JSON schema test inspects `sidecars/sp-radar/sidecar.json` and rejects any `write_file(` grant or mutating `command(` grant.
- **`SEC-004`** — `sp-trim.py` must sanitize generated log filenames and reject path traversal outside `--log-dir`.
  - **Acceptance:** `SEC [UNIT]` Passing `--log-dir` with traversal segments or crafted command names ensures the written log file resolves strictly inside the resolved `--log-dir`.
- **`SEC-005`** — `scripts/deploy-local.sh` must run only via explicit operator invocation and must not weaken `agy-security-guard` rules on `~/.gemini/config/hooks.json` or `agy-security-guard/`.
  - **Acceptance:** `SEC [UNIT]` Static inspection confirms no hook invokes `deploy-local.sh` and `deploy-local.sh` never writes to `~/.gemini/config/hooks.json` or `agy-security-guard/`.

### Non-Goals

- **`NG-001`** — `spec-pipeline` does not add hidden model fallback chains when a configured model name is missing or unavailable.
- **`NG-002`** — `spec-pipeline` does not modify repository source files from background sidecars or MCP dashboard actions.
- **`NG-003`** — `spec-pipeline` does not register eager MCP servers or add slash commands beyond the 9 canonical skills.
- **`NG-004`** — `spec-pipeline` does not bundle Node.js or npm build artifacts inside the Python plugin runtime.
