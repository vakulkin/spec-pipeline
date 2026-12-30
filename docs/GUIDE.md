# Spec Pipeline Operator & User Guide (v5.3.0)

Complete English reference for `spec-pipeline`, a contract-first, token-disciplined Antigravity plugin combining specification-driven development, stateless wave autopilot, 8-vertical auditing, per-repo GitHub Issues tracking (`/sp-tasks`), and safety/context hooks.

---

## 1. Overview & Core Principles

- **Contract-First SSOT:** Specifications (`docs/SPEC.md` and `docs/specs/*.md`), architecture decisions (`docs/DECISIONS.md`), and project memory (`AGENTS.md`) state affirmatively what the system IS and DOES right now.
- **Gates (`CLOSED` / `OPEN`):**
  - `CLOSED` (default for read/audit/debug/discover/ship/tasks/update): read-only plus `<artifactDir>/scratch/`.
  - `OPEN` (edits permitted): entered automatically by `/sp-blueprint`, `/sp-plan`, and `/sp-build` at `0` `BLOCKER`s, or on explicit `apply` for read-first commands. Closed immediately after verification.
- **Tiers (`QUICK` | `SLICE` | `FULL` | `LENS`):**
  - `QUICK` (`<= 3` files, `0` contract changes): skips `docs/PLAN.md` and ADRs.
  - `SLICE` / `FULL`: split into vertical stages in `docs/PLAN.md` (`<= 5` prod files, hard max `6`; `<= 8` test files; `<= 6` findings; `<= 25` turns per stage).
  - `LENS`: scoped `/sp-sync` audit pass (`arch`, `db`, `sec`, `qa`, `ui`, `perf`, `sync`, `refactor`, or `all`).
- **Stop-Loss:** Cite `file:line` for every claim. Halt to `Gate: CLOSED` after `2` consecutive failures on the same target. Never run full test suites mid-wave (targeted `Gate-Fast` only; `Gate-Full` once at wave end; E2E deferred to final stage or `/sp-ship`).
- **Context & File Budgets:**
  - `rules/AGENTS.md` `<= 1800 B` (no YAML frontmatter, no Cyrillic).
  - `references/verticals.md` `<= 2200 B`.
  - Project `AGENTS.md` `<= 8 KB` (no frontmatter), `docs/DECISIONS.md` `<= 8 KB`, `docs/PLAN.md` `<= 16 KB` soft budget (`--strict-budgets`).
  - Prod files `<= 800 LOC`; schedule helper extraction before adding logic to a monolith.
- **No-Echo, Human Briefing & Smart `Next:` Footer:** Never paste full generated specs/plans into chat; report file path + 3-5 line delta, plus a chat-only plain-language **Human Briefing** (`references/briefing.md`: what, why, approach/trade-offs, nuances, next steps). Control verbosity per project in `AGENTS.md` via `Explain-Mode: full|brief|off` (default: `full`). Omit `Next:` mid-Q&A; otherwise end every completed command with `<= 4` lines: `Next: Chat: NEW CHAT | CONTINUE` (`NEW CHAT` only when state is persisted on disk/GitHub Issue or handed off with an explicit anchor; `CONTINUE` for chat-only decisions), `Run:`, `Also useful now:` (2-3 situational `/sp-*` commands), and `Model:`.

---

## 2. Command Reference (9 Commands)

| Command | Gate | Primary Inputs | Artifacts / Effects | Typical Next Step |
| :--- | :--- | :--- | :--- | :--- |
| `/sp-tasks [init-labels\|list\|get\|add\|update\|import\|close]` | `CLOSED` -> `apply` | `gh` CLI, `AGENTS.md`, `git remote` | Filtered local issue view; standard label writes + REST 403 fallback | `/sp-plan #<N>` |
| `/sp-discover [scope]` | `CLOSED` (`apply` for bootstrap) | Repo files, user notes, `verticals.md` | `R01..RNN` extraction ledger, `Q01..QNN` fork ledger; optional `AGENTS.md` (with `Project-Code:`) + `docs/DECISIONS.md` | `/sp-blueprint [scope]` |
| `/sp-blueprint [scope]` | `OPEN` (`0` `BLOCKER`s) | Locked Q-Ledger decisions | `docs/SPEC.md` (sharded to `docs/specs/*.md` if `> 20-28 KB`), `docs/DECISIONS.md` ADRs | `/sp-plan [scope]` |
| `/sp-plan [scope]` | `OPEN` (`0` `BLOCKER`s) | `SPEC.md`, ADRs, optional `#<N>` | `docs/PLAN.md` (`<= 16 KB`, `Task: #<N>` header when tracked), sets issue `In Progress` | `/sp-build all` |
| `/sp-build [stage\|all\|scope]` | `OPEN` (`0` `BLOCKER`s) | `docs/PLAN.md`, `sp-preflight.py` | Single wave (`Red -> Green`) or autopilot via `sp-wave-runner.py`; marks passed stages `[x]` | `/sp-build Stage-(N+1)` or `/sp-ship` |
| `/sp-debug [scope]` | `CLOSED` -> `apply` | Symptom, logs, open files | Hypothesis Matrix `H1..Hk`, Sibling Sweep, failing regression test, surgical fix | `/sp-ship` or `NEW CHAT` |
| `/sp-sync [lens] [scope]` | `CLOSED` -> `apply` | Repo, SSOT specs, `sp-audit-prep.py digest` | `4-6` sequential `sp-cold-eyes` units, confirmed `P0/P1/P2`, `Observed Risks`, wave plan | `apply all` or `NEW CHAT` |
| `/sp-ship [scope]` | `CLOSED` -> `apply` | Git diff, `sp-verify.py --strict-budgets --full-scan`, `dead-code`, `crosscut --lens sec`, optional `<Local-Deploy-cmd> --check` | 7-point scorecard, `Installed: SYNCED\|DRIFT(N)`, rollback plan, `VERDICT: SHIP\|BLOCKED`; on `apply`: deletes `PLAN.md`, runs `--ship` tracker update | `NEW CHAT` |
| `/sp-update [all\|radar\|audit\|tokens\|releases\|eval]` | `CLOSED` -> `apply` | `config/last-update.json`, `config/update-sources.json`, transcripts, radar feeds | AI-dev radar delta, skeptical harness audit (`PASS`/`WARN`/`FAIL`), live `--check-models` drift check, read-only `--portfolio` report, 30d `guard-state-*.json` pruning, token report (`Cold%`, `Dup`/`CmpDup`), `--mode eval` JSONL history deltas, mutable `last-update.json` via `--mark-checked` | `NEW CHAT` |

### Status Line Format

Start every `/sp-*` reply with:

```text
Mode: /sp-<cmd> · Tier: QUICK|SLICE|FULL|LENS · Gate: CLOSED|OPEN
```

Append `· Progress: LOCKED k/N` or `· ACTIVE: QXX` during discovery/planning Q&A.

---

## 3. Per-Repo GitHub Issues Tracker (`/sp-tasks`)

The tracker stores tasks directly as GitHub Issues inside each repository, keeping per-repo `docs/PLAN.md` focused strictly on one active issue (`Task: #<N>`) at a time without requiring GitHub Projects v2 (`project` scope).

### 3.1 CLI Resolution, Repo Detection & `AGENTS.md` Metadata

`scripts/sp-tasks.py` resolves `gh` automatically in this order:
1. Explicit `--gh-bin <path>` or `SP_GH_BIN` environment variable.
2. Antigravity GitHub plugin launcher: `~/.gemini/config/plugins/github/skills/github/scripts/gh` (or `gh.cmd` on Windows).
3. System `gh` on `PATH`.

Repository (`owner/repo`) resolution order:
1. Explicit `--repo-slug <owner/repo>` (or `-R <owner/repo>`).
2. `Tracker-Repo: owner/repo` declared in `AGENTS.md` (optional override).
3. `git -C <repo_root> remote get-url origin` (SSH or HTTPS GitHub URL).

Optional `AGENTS.md` metadata:

```markdown
- **Project-Code:** `SP`
- **Tracker-Repo:** `owner/repo`
- **Tracker-Deploy:** `standard`
```

Use `Tracker-Deploy: manual-staging-prod` when production rollouts require manual steps (e.g., manual staging verification, infrastructure cutover, or human release approval gates). Omit `Tracker-Repo:` when `origin` already points to GitHub. `Project-Code:` (`^[A-Z][A-Z0-9]{1,7}$`) is parsed via the single SSoT in `scripts/_sp_common.py`, fails `sp-verify.py` when invalid, surfaces as `code=<CODE>` in `SessionStart` skeletons and `sp-tasks.py list` headers, and populates `"projectCode"` in `sp-tasks.py get` JSON.

#### Cross-Service Naming Conventions (`Project-Code:`)

| Target | Pattern | Example (`SP`) |
| :--- | :--- | :--- |
| Env vars / Secrets | `<CODE>_<KEY>` | `SP_API_KEY` |
| Services / Buckets | `<code_lc>-<service>` | `sp-radar` |
| Alerts / Calendar | `[<CODE>] <Event>` | `[SP] Release check` |
| Backups / Exports | `<code_lc>_<env>_<date>` | `sp_local_20261229` |

### 3.2 Standard Labels Schema

Run `init-labels` once per repository (idempotent, uses `--force`):

```bash
python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-tasks.py --repo <repo_root> init-labels
```

| Category | Labels | Meaning |
| :--- | :--- | :--- |
| Priority | `P0`, `P1`, `P2` | Critical, high, normal priority |
| Status | `status:in-progress`, `status:staging`, `status:blocked` | Open with no `status:*` label = `To Do`; closed issue = `Done` |
| Owner | `owner:agent`, `owner:manual`, `owner:client` | Who executes the task |

If you want a Kanban board, enable GitHub Projects in the repository UI and turn on Auto-add for issues — `sp-tasks.py` requires only `repo, read:org, gist, workflow` scopes.

### 3.3 Issue Body Format & REST 403 Fallback

Structured header lines are stored at the top of the issue body (preserved across partial `update` calls):

```text
Ref: Stage-4
Due: 2027-01-15
Legacy-ID: APP-02

Scope, acceptance criteria, or context notes.
```

In environments with strict read-only GraphQL egress, write commands (`gh issue create`, `edit`, `close`, `reopen`, `label create`) can fail with HTTP 403. `sp-tasks.py` automatically falls back to REST (`gh api -X POST repos/{owner}/{repo}/issues`, `PATCH repos/{owner}/{repo}/issues/{number}`, `POST/PATCH repos/{owner}/{repo}/labels`) and reports `"via": "rest"` in its JSON output.

### 3.4 Adding & Importing Tasks (Cross-Language Dedup)

Before adding a task, run `prepare-add` (or `check-dup`) with `--out-index`:

```bash
python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-tasks.py --repo <repo_root> prepare-add \
  --title "Add invoice PDF export" --priority P1 --owner Agent \
  --ref "docs/specs/billing.md" --notes "Goal: ..." --out-index
```

How deduplication works:
- Deterministic matching checks exact normalized title, stage references (`Stage-N`), file slugs (`*.php`, `*.ts`, `*.py`, etc.), and token Jaccard similarity (`>= 0.25`) across **open and closed** issues.
- `--out-index` emits `repoIndex` (`#<N> | <Status> | <Title>`) so the agent can also spot semantic / cross-language duplicates (any language) before creating an issue.
- On `apply`, run `sp-tasks.py --repo <repo_root> add ...` to create the issue.

For `/sp-tasks import`: run `sp-tasks.py --repo <repo_root> import [--plan <path>] [--items-json <path>]` (dry-run by default), review skipped duplicates and items to create, then re-run with `--apply`.

### 3.5 Single-Task `docs/PLAN.md` Lifecycle

1. **List active issues:** `sp-tasks.py --repo <repo_root> list` (hides closed/`Done` issues for O(1) context and appends `| <url>` using the explicit `url` or deterministic `https://github.com/<owner>/<repo>/issues/<N>` fallback; add `--all`, `--status`, `--priority`, or `--owner` to filter). In chat reports, Briefings, Triage, and `Next:`, always format GitHub Issues as clickable `[#<N>](url)` + short title and concise user-language summary (never bare `#<N>`). In Antigravity sandbox, `GH_TOKEN` is injected only into top-level plugin `gh` commands — run `sp-tasks.py --repo <repo_root> meta`, then pipe top-level `gh issue list ... | python3 -B .../sp-tasks.py --repo <repo_root> --input - list`.
2. **Plan one issue:** `/sp-plan #<N>`
   - Reads only that issue via `sp-tasks.py --repo <repo_root> get <N>` (populates `url` with the same deterministic fallback when omitted; or pipe top-level `gh issue view <N> ... | sp-tasks.py --repo <repo_root> --input - get <N>` in sandbox).
   - If `docs/PLAN.md` already has unchecked `[ ]` stages for another `Task:` ID (or a legacy multi-stage roadmap without `Task:`), pauses and asks before replacing it.
   - Writes `Task: #<N>` (or linked `Task: [#<N>](url)`) in the first `25` lines of `docs/PLAN.md` (accepted by `sp-verify.py`, which warns when `Tracker-Repo:`, `Tracker-Deploy:`, or a GitHub `origin` remote is present and no task header is set).
   - Transitions status from `To Do` to `In Progress` via `sp-tasks.py --repo <repo_root> update <N> --status "In Progress"` (with `--input - --emit-gh` in sandbox, then execute the emitted top-level `gh` command).
3. **Build:** `/sp-build all` (or wave-by-wave `/sp-build Stage-N`) executes stages strictly scoped to that issue.
4. **Ship & close:** `/sp-ship` verifies the 7-point gate. When `VERDICT: SHIP` and all stages are `[x]`, `apply`:
   - Deletes `docs/PLAN.md`.
   - Runs `sp-tasks.py --repo <repo_root> update <N> --ship` (or `--input - --emit-gh` in sandbox).
   - Refreshes `AGENTS.md` and re-runs `sp-verify.py <repo_root> --strict-budgets --full-scan`.

### 3.6 Deployment Modes & `--ship` Behavior

| `Tracker-Deploy` | Current Status | Status After `--ship` | Rationale |
| :--- | :--- | :--- | :--- |
| `standard` | `To Do` / `In Progress` / `Staging` | `Done` (closed, `status:*` stripped) | Standard merge/release completes the issue. |
| `manual-staging-prod` | `To Do` / `In Progress` | `In Progress` (open) | Local work shipped; awaits manual Staging replay. |
| `manual-staging-prod` | `Staging` | `Staging` (open) | Remains in `Staging` until manual Prod verification completes; then close via `update <N> --status Done`, `close <N>`, or `Closes #<N>` on PR merge. |

### 3.7 Direct CLI Reference (`scripts/sp-tasks.py`)

Global flags: `--repo <repo_root>` (reads `AGENTS.md` and `git remote get-url origin`), `--repo-slug / -R <owner/repo>`, `--gh-bin <path>` (or `SP_GH_BIN`), `--input / --mock-data <path|->` (JSON file or stdin pipe from top-level `gh`), `--emit-gh` (print top-level `gh` write commands + REST 403 fallbacks instead of spawning `gh`).

| Subcommand | Purpose | Key Flags |
| :--- | :--- | :--- |
| `meta` | Print resolved `repo`, `deployMode`, `projectCode`, `ghBin`, and top-level `gh` read commands | none |
| `init-labels` | Idempotently create all 9 standard labels | `--emit-gh` |
| `list` | Compact filtered view of issues with trailing `\| <url>` (hides `Done` by default) | `--status`, `--priority`, `--owner`, `--all`, `--limit 40` |
| `get <#N\|N>` | JSON record for 1 issue with parsed body metadata and fallback `url` | positional `<#N\|N>` |
| `check-dup` | Duplicate check across open + closed issues | `--title`, `--ref`, `--out-index` |
| `prepare-add` | Read-only enum validation + dup check + ready `add` command | `--title`, `--priority`, `--status`, `--owner`, `--ref`, `--notes`, `--due`, `--out-index` |
| `add` | Create issue (REST 403 fallback) | `--title`, `--priority`, `--status`, `--owner`, `--ref`, `--notes`, `--due` |
| `update <#N\|N>` | Update fields/labels/state (`--description` aliases `--notes`) | `--title`, `--status`, `--priority`, `--owner`, `--ref`, `--notes`, `--due`, `--ship` |
| `close <#N\|N>` | Close issue and strip `status:*` labels | `--reason completed\|not_planned` |
| `import` | Deduplicated import from `docs/PLAN.md` or JSON array | `--plan`, `--items-json`, `--priority`, `--owner`, `--apply` |

### 3.8 Issues-First Change Sync

When a project has a GitHub Issues tracker configured (`Tracker-Repo:`, `Tracker-Deploy:`, or a GitHub `origin` remote) and the user requests a change to requirements, scope, or approach on an already-tracked task:

1. **Update Issue `#<N>` first:** run `sp-tasks.py --repo <repo_root> update <N>` (or the top-level `gh issue edit` command emitted via `--emit-gh` in sandbox) to update `title`/`body` while preserving existing `Ref:`, `Due:`, and `Legacy-ID:` header lines.
2. **Record a delta comment:** run `gh issue comment <N> -R <owner/repo> --body "..."` with a concise summary of what changed and why.
3. **Then update local SSOT and code:** only after Issue `#<N>` is synced (or upon explicit user confirmation), update `docs/SPEC.md`, `docs/DECISIONS.md`, `docs/PLAN.md`, `AGENTS.md`, and source files.
4. **If no matching issue exists:** propose creating one via `/sp-tasks add` before applying the change.

---

## 4. End-to-End Playbooks

### 4.1 New Project Bootstrap

1. `/sp-discover` -> answer Q-Ledger -> `apply` to bootstrap `AGENTS.md` and `docs/DECISIONS.md`.
2. Initialize standard labels via `/sp-tasks init-labels` and optionally set `Tracker-Deploy:` (and `Tracker-Repo:` if needed) in `AGENTS.md`.
3. `/sp-blueprint` -> lock Contract-Only SSOT (`docs/SPEC.md` / `docs/specs/*.md`, `ADR-###`).
4. `/sp-plan #<N>` -> slice into vertical stages -> `/sp-build all` -> `/sp-ship`.

### 4.2 Daily Tracked Feature Work

1. Start in a fresh chat: `/sp-tasks list` to inspect active GitHub Issues for the current repo.
2. `/sp-plan #<N>` (sets `status:in-progress`, writes `docs/PLAN.md` with `Task: #<N>`).
3. **New chat:** `/sp-build all` (runs autopilot waves in fresh workers; halts cleanly on gate failure).
4. **New chat:** `/sp-ship` -> review 7-point scorecard -> `apply` to clean up `docs/PLAN.md` and run `--ship`.

### 4.3 Bugfix (`/sp-debug`)

1. `/sp-debug <symptom>` runs `sp-context.py`, builds Hypothesis Matrix `H1..Hk`, performs Sibling Sweep via `sp-audit-prep.py crosscut`.
2. Never edits before root cause is proven with verbatim `file:line` evidence.
3. On `apply`: writes failing regression test first (`Red -> Green`), applies minimal fix to root + siblings, runs `Gate-Full` + `sp-verify.py`, closes to `Gate: CLOSED`.

### 4.4 Audit & Refactor (`/sp-sync`)

1. `/sp-sync [all|arch|db|sec|qa|ui|perf|sync|refactor] [scope]` runs one-shot `sp-audit-prep.py digest`.
2. Splits large scopes into `4-6` sequential `sp-cold-eyes` units (strict `limits.models.sync` = `Gemini Helium (Medium)`, `limits.models.retry` = `Gemini Neon (High)` for escalations; `<= 25 read_file` calls/unit).
3. Re-verifies every `P0/P1` with bounded reads, outputs `Observed Risks` quarantine + wave plan; `refactor` enforces zero external behavior change with characterization tests in `Move 1`.
4. Run `apply all` to execute refactor/remediation waves via `sp-wave-runner.py`.

---

## 5. Safety Hooks, Context Governor & Pre-Flight

### 5.1 Context Governor & Auto Context Handoff (`PreInvocation`)

Implemented in `scripts/_sp_session_hooks.py` (invoked via `sp-guard.py` on `invocationNum == 0`; zero hard blocks, skipped for subagents):

- `< 120K`: silent.
- `120K - 199K`: with `enableAutoHandoff` `true` (default), emits a `user_markdown` notice plus 1-time debounced `systemMessage` instructing the agent to finish the active step and proactively output a ready-to-paste handoff prompt (fenced block using `references/handoff.md` template, or run `scripts/sp-handoff.py`). With `enableAutoHandoff` `false`, emits a `user_markdown` notice with zero `systemMessage` recommending `NEW CHAT` or `/compact`.
- `200K - 399K`: `HIGH` notice (`contextHighTokens: 200000`) + 1-time debounced `systemMessage` with mandatory auto-spawn via `scripts/sp-handoff.py` per `references/handoff.md` returning the clickable `[Title](conversation://<id>)` link (with `enableAutoHandoff` `false`, wraps up and ends with `Next: Chat: NEW CHAT`).
- `>= 400K` or post-`/compact`: `CRITICAL` notice + resets read dedup log on `CHECKPOINT` + mandatory stop-edits auto-spawn via `scripts/sp-handoff.py` returning `[Title](conversation://<id>)` (with `enableAutoHandoff` `false`, ends with `Next: Chat: NEW CHAT`).

When `enableAutoHandoff` is `true` (default), follow [references/handoff.md](../references/handoff.md) (`execute` or `pause` mode) and invoke `scripts/sp-handoff.py` using the prefix-match-safe `--prompt-file` flow:

```bash
python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-handoff.py \
  --title "Stage-N: <goal>" --prompt-file <artifactDir>/scratch/handoff-prompt.md --archive-source
```

Key CLI flags: `--title`, `--prompt-file` / `--prompt` (mutually exclusive), `--model` (strictly resolved from `config/guard-policy.json` `limits.models.handoff` and mapped to `CreateConversation` slugs via `limits.modelRegistry.handoffSlugMap`, default `"Orchestrator (Neon)"`), `--tag` (repeatable; `handoff` is always included), `--archive-source`, `--project-id`, `--source-id`, `--ls-address`, `--dry-run`, `--json`. `sp-handoff.py` reads `ANTIGRAVITY_LS_ADDRESS` (loopback only), `ANTIGRAVITY_CSRF_TOKEN` (never printed or logged), `ANTIGRAVITY_PROJECT_ID`, and `ANTIGRAVITY_CONVERSATION_ID` from `os.environ`, preserves full scrubbed `HTTPError` bodies without 200-char truncation, prints `[Title](conversation://<id>)` on success, and advises `BypassSandbox=true` if HTTP 403 or connection refused occurs inside the sandbox.

Configure in `config/guard-policy.json` (or `$PLUGIN_DATA/guard-policy.json`): `contextWindowTokens`, `contextWarnTokens`, `contextHighTokens` (default `200000`), `contextCriticalTokens`, `enableContextNotice`, `enableAutoHandoff`, `models` (`worker`, `retry`, `sync`, `handoff`), `modelRegistry` (`validDisplayNames`, `handoffSlugMap`), `enableCliCompression`, `cliCompressionMode` (`"hybrid"` | `"trim"` | `"off"`), `autoSyncWaitMs` (`10000`), `heavyPluginSkillThreshold` (`8`), `enableMcpCheck`, `enablePreflightCheck`, `updateReminderDays` (default `14`; `0` disables the `SessionStart` zero-token `/sp-update` reminder when `last-update.json` is stale), `globalMcpAllowlist` (default `["github"]`).

### 5.2 Project MCP & Pre-Flight (`SessionStart`, `PreInvocation`, CLI)

Declare project requirements in `AGENTS.md` (and optional per-stage `MCP:` overrides inside `docs/PLAN.md`):

```markdown
MCP: site-db, site-api
Required-Files: .env.local, config/local.json
```

- Checks plugin enabled/disabled state, surfacing disabled required plugins and enabled foreign plugins (excluding `globalMcpAllowlist`) with direct `[name](customization://<dir>)` links.
- Checks `Required-Files` existence only (contents are never read).
- Verifies global MCP guard (`mcp-readonly-guard`) status inside `~/.gemini/config/hooks.json`.
- Manual CLI: `python3 -B scripts/sp-preflight.py <repo_root> [--stage Stage-N] [--strict] [--json]`.

### 5.3 Global MCP & CLI Security Guard Integration & Operator Local Deploy

When `agy-security-guard` (`~/.gemini/config/hooks.json`) is installed:
- Writes to `~/.gemini/config/` (including installed plugin files) are hard-blocked (`deny`); stage updates externally and apply manually.
- `BypassSandbox=true` commands may trigger `force_ask` manual approval. Review GitHub issue writes (`add`, `update`, `close`, `import --apply`) before confirming.

#### `Local-Deploy:` Declaration & Drift Detection

Declare installed-copy targets in `AGENTS.md` outside fenced code blocks (keep the line free of trailing parenthetical notes because `scripts/_sp_radar.py` parses `<cmd> -> <target>` directly):

```markdown
# Directory mode (whole repo compared against target directory)
- **Local-Deploy:** `scripts/deploy-local.sh` -> `~/.gemini/config/plugins/spec-pipeline`

# File-pair mode (comma-separated <src>:<dest> pairs; relative src must stay inside repo root)
- **Local-Deploy:** `./install.sh` -> `a.py:/path/to/a.py`, `b.py:/path/to/b.py`
```

Drift detection in `scripts/_sp_radar.py` is read-only (zero writes, zero subprocesses) and powers three surfaces:
- **`SessionStart`:** emits a zero-token `user_markdown` badge when status is `DRIFT` or `MISSING`.
- **`sp-update.py --portfolio`:** displays the `Installed` column (`SYNCED`, `DRIFT(N)`, `MISSING`, or `-`).
- **`/sp-ship`:** runs read-only `<Local-Deploy-cmd> --check` in Step 1 and reports `Installed: SYNCED | DRIFT(N)` (plus exact operator deploy and `--check` commands on drift) without failing `VERDICT: SHIP` and with zero auto-deploy (`SEC-005`).

#### Operator-Run `scripts/deploy-local.sh`

For explicit operator-run plugin updates, use `scripts/deploy-local.sh` (never invoked by any hook or sidecar):

```bash
./scripts/deploy-local.sh --check       # read-only drift check (exit 0 SYNCED, exit 2 DRIFT)
./scripts/deploy-local.sh --dry-run     # preview deploy without changes
./scripts/deploy-local.sh               # run Gate-Full, backup, rsync, stamp .deploy-meta.json
./scripts/deploy-local.sh --rollback    # restore newest spec-pipeline-* backup (add --dry-run to preview)
```

`scripts/deploy-local.sh` runs a macOS `uchg` pre-check on `SP_TARGET_DIR/mcp_config.json` (aborting with exit `1` and a `chflags nouchg` hint before creating backups or mutating files), runs `Gate-Full` (unless `SP_SKIP_GATE=1`; skipped for `--check` and `--rollback`), creates a timestamped backup in `SP_BACKUP_DIR` (default `~/.gemini/antigravity/sp-data/backups/`) retaining the newest `5` backups, syncs to `SP_TARGET_DIR` (default `~/.gemini/config/plugins/spec-pipeline`) via `rsync -av --delete` excluding `.git`, `.vscode`, `__pycache__`, `.pytest_cache`, `.DS_Store`, `docs/PLAN.md`, and `.deploy-meta.json`, and atomically writes `.deploy-meta.json` (`version`, `gitSha`, `dirty`, `deployedAt`, `fileCount`). It refuses `/`, `$HOME`, `~/.gemini/config/hooks.json`, and `agy-security-guard/`.

---

## 6. Wave Autopilot & Verification Tooling

### 6.1 Wave Runner (`scripts/sp-wave-runner.py`)

Invoked via `run_workflow` by `/sp-build all` or `apply all` (never `read_file` `sp-wave-runner.py`; pass `ScriptPath` directly):

- Parses unchecked `[ ]` stages in `docs/PLAN.md` (`<= 6` files unless `allow_oversize`).
- Spawns a fresh stateless `sp-wave-worker` per stage (`<= 25` turns, fast targeted tests only), resolving models strictly from `limits.models` (`worker: "Gemini Helium (High)"`, `retry: "Gemini Neon (High)"`, `sync: "Gemini Helium (Medium)"`, `handoff: "Orchestrator (Neon)"`) with fail-fast errors on missing/invalid values and zero hidden fallbacks.
- Groups adjacent `[ ]` stages concurrently in `workspace="share"` only when every stage in the batch declares `Parallel: safe` and has strictly disjoint `Target files:`; all other stages run sequentially.
- Runs `sp-verify.py` + `Gate-Full` externally after each stage or integrated parallel batch (`gate_timeout=120`s; strips E2E segments into `unverifiedE2eStages` for `/sp-ship`).
- Marks `[x]` only after external gate pass; retries once with `limits.models.retry`.
- Emits per-stage `BRIEFING <Stage>:` logs and stores structured `stageBriefings` (`what`, `why`, `approach`, `nuances`) in the JSON report for post-run walkthroughs.
- Commits `wip(<Stage>)` off `main`/`master` unless `--no-commit`; never pushes.
- Runs scoped read-only `sp-cold-eyes` (`tools: [read_file, send_message]`, model from `limits.models.sync`) on changed files unless `--no-sync` or tiny delta (`<= 2 files, < 80 lines`).

### 6.2 Verification & Telemetry Scripts

- `scripts/sp-verify.py <repo_root> [--strict-budgets] [--full-scan] [--files ...]`: validates memory budgets, markdown tables, placeholders, Spec/ADR ID cross-refs, `Project-Code:` (`^[A-Z][A-Z0-9]{1,7}$`), `Tracker-Repo`/`Tracker-Deploy`/GitHub `origin` vs `PLAN.md` `Task: #<N>` header, code hygiene, and file cohesion (`<= 800 LOC`).
- `scripts/sp-trim.py --log-dir <path> [--max-lines 80] [--max-bytes 6144] -- <command...>`: preserves the child exit code, writes raw stdout/stderr into `--log-dir`, and prints a bounded summary referencing the saved log path (used by `sp-guard.py` `PreToolUse.overwrite` when `rtk` is unavailable or outside the `rtk` whitelist).
- `scripts/sp-audit-prep.py digest <repo_root> --lens <lens>`: one-shot pre-check combining verify, dead-code, outline, and crosscut (detects optional `sg` / `ast-grep` on `PATH` and skips cleanly when absent).
- `scripts/sp-context.py <repo_root> --focus ... --text ...`: builds compact pointer map (`DEF` / `file:line` windows) so agents avoid blind searches.
- `scripts/sp-update.py --mode <all|radar|audit|tokens|releases|eval> [--latest N] [--repo <name>] [--since YYYY-MM-DD] [--fetch] [--with-tests] [--check-models] [--portfolio] [--portfolio-roots DIRS] [--mark-checked] [--app-version VER] [--data-dir DIR] [--out-file PATH] [--json]`: combines token telemetry (`main`/`worker`/`sub`, `Cold%`, `Dup` vs `CmpDup`, `/compact` count, unused skills), `--mode eval` versioned delta history (`${PLUGIN_DATA}/eval-history.jsonl`: `tokens/task`, `Cold%`, `msC%`, `avgTurns`, `retries`), `--check-models` live `CreateConversation` drift detection (also run in `--mode audit`), read-only `--portfolio` checks across local repos, automatic 30-day pruning of stale `guard-state-*.json` files in `${PLUGIN_DATA}`, deterministic harness audit (`scripts/_sp_harness_audit.py`: rules budget, skill ceilings, `.agents/rules/*.md` frontmatter and `24 KB` cap, heavy unused global plugins, `sp-cold-eyes` read-only check, hooks/MCP hygiene, script LOC), and AI-dev radar + Antigravity release delta (`scripts/_sp_radar.py`, `config/update-sources.json`). Passing `--mark-checked` saves `lastCheckedDate`, `pluginVersion` (from `plugin.json`), `lastAntigravityAppVersion`, and `seenUrls` to mutable `~/.gemini/antigravity/sp-data/last-update.json` (or `--data-dir` / `$PLUGIN_DATA`) without touching `config/last-update.json`.
- Plugin self-test:

  ```bash
  python3 -B -m unittest discover -s tests -p "test_*.py" -v
  python3 -B scripts/sp-verify.py . --strict-budgets --full-scan
  ```

### 6.3 Weekly Radar Sidecar & `/schedule` Setup

- **Sidecar (`sidecars/sp-radar/sidecar.json`):** Uses `"builtin": "schedule"`, `"restart_policy": "always"`, and cron `"0 9 * * 1"` to run read-only `sp-update.py --mode radar --fetch --out-file ${PLUGIN_DATA}/radar-latest.md` with empty `agent_permissions` (zero repository mutations). When `${PLUGIN_DATA}/radar-latest.md` contains unseen items vs `last-update.json`, `SessionStart` emits a compact zero-token `user_markdown` badge for main sessions only.
- **`/schedule` Alternative:** If you prefer not to run a background sidecar, configure a recurring Monday automation via `/schedule`:

  ```text
  /schedule 0 9 * * 1 Run python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-update.py --mode radar --fetch --out-file ~/.gemini/antigravity/sp-data/radar-latest.md and summarize new deltas only.
  ```

  Keep scheduled radar jobs read-only and scoped to `${PLUGIN_DATA}/radar-latest.md`.

### 6.4 Antigravity UI Efficiency Controls & `/sp-plan` + `Orchestrator` Coordination

- **Model Selection (`Orchestrator (Neon)`):** Use `Orchestrator (Neon)` for multi-step coordination and auto-handoff chats (`limits.models.handoff`). Reserve `Gemini Helium (High)` for implementation waves, `Gemini Neon (High)` for failed-stage retries, and `Gemini Helium (Medium)` for scoped `sp-cold-eyes` audits.
- **Thinking Levels:** Match thinking level to task complexity (`Low` for mechanical edits/lookups, `Medium` for bounded audits/reviews, `High` for complex debugging or multi-file stage execution) to avoid wasting budget on trivial turns.
- **`@` Mentions:** Attach exact files or symbols with `@` mentions instead of asking the agent to scan the repository. Combine with `sp-context.py` pointer maps for minimal read overhead.
- **Project Allowlists:** Configure Project Allowlists in Antigravity workspace settings so routine read/verify commands stay frictionless while destructive commands, external writes, and unsandboxed executions remain gated.
- **Per-Repo Plugin Exclusion (`.agents/plugins.json`):** When `_sp_harness_audit.py` or `sp-preflight.py` warns about unused global plugins exposing `>= 8` skills (`heavyPluginSkillThreshold`), exclude them per repository in `.agents/plugins.json`:

  ```json
  {
    "exclude": ["unused-heavy-plugin"]
  }
  ```

- **`/sp-plan` + `Orchestrator` Coordination:** Use `/sp-plan` to slice work into vertical stages (`<= 6` files, `<= 25` turns) and add `Parallel: safe` only to adjacent stages with strictly disjoint `Target files:`. Run `/sp-build all` (or hand off to `Orchestrator (Neon)`) so `sp-wave-runner.py` dispatches disjoint batches in `workspace="share"`, runs `Gate-Full` after integration, and escalates failed stages once to `limits.models.retry` before halting.

---

## 7. Troubleshooting & FAQ

- **`Could not determine GitHub repository (owner/repo)`:** Ensure `git remote get-url origin` points to GitHub, add `Tracker-Repo: owner/repo` to `AGENTS.md`, or pass `--repo-slug owner/repo`.
- **`gh CLI not found` or `HTTP 401`:** Verify GitHub is connected via `list_plugin_accounts` (or install `gh` on `PATH`), then confirm `~/.gemini/config/plugins/github/skills/github/scripts/gh auth status`.
- **`gh auth login` inside `sp-tasks.py` while direct plugin `gh` works:** Expected in Antigravity sandbox, which injects `GH_TOKEN` only into top-level plugin CLI commands, not `python3` child subprocesses. Run `sp-tasks.py --repo <repo_root> meta`, pipe top-level `gh issue list|view ... | python3 -B .../sp-tasks.py --repo <repo_root> --input - ...` for reads, and pass `--emit-gh` for writes.
- **GraphQL write `HTTP 403`:** Expected in strict read-only GraphQL egress environments; `sp-tasks.py` automatically retries via REST (`gh api -X POST|PATCH`) and marks `"via": "rest"`.
- **`sp-verify.py` warns `Repo uses GitHub tracker (...) but docs/PLAN.md has no 'Task: #<N>' header`:** Add `Task: #<N>` near the top of `docs/PLAN.md` or retire the completed plan via `/sp-ship`.
- **Writes blocked in `~/.gemini/config/plugins/spec-pipeline/`:** Expected when `agy-security-guard` is active. Stage changes in a writable directory or scratch folder, or run the operator-only `scripts/deploy-local.sh` manually from your terminal (with `SP_TARGET_DIR`, `SP_BACKUP_DIR`, `SP_SKIP_GATE`, or `--dry-run` as needed).
