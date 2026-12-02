# Spec Pipeline — Contract-First Harness

Token-disciplined Antigravity plugin: `9` commands, `8` verticals ([verticals.md](references/verticals.md), `<= 2.2 KB`), `/sp-sync` (`Spec`/`UI`/`Code` + `T-Ref`) via read-only `sp-cold-eyes`, wave runner (`scripts/sp-wave-runner.py` via `run_workflow`) with fresh `sp-wave-worker` per stage, compact [rules/AGENTS.md](rules/AGENTS.md) (`<= 1.8 KB`), and `11` zero-dep Python scripts.

## Commands

| Command | Purpose | Default Gate |
| :--- | :--- | :--- |
| `/sp-init [scope]` | Bootstrap `AGENTS.md` (`<= 8 KB`), `docs/DECISIONS.md`, `Gate-Fast`/`Gate-Full` | `CLOSED` -> `apply` |
| `/sp-discover [scope]` | Extract `R01..RNN` + `Q01..QNN` ledger or run 8-vertical grill | `CLOSED` |
| `/sp-blueprint [scope]` | Write Contract-Only SSOT (`docs/SPEC.md`, shards, `spec.html`) + ADRs | `OPEN` (`0` `BLOCKER`s) |
| `/sp-plan [scope]` | Slice into vertical stages `## Stage-1 [ ] .. N` (`<= 25` turns, `<= 6` files) | `OPEN` (`0` `BLOCKER`s) |
| `/sp-build [stage\|all\|scope]` | Run 1 wave (`Red -> Green`) or autopilot `[ ]` stages (`/sp-build all`) | `OPEN` (`0` `BLOCKER`s) |
| `/sp-sync [lens] [scope]` | 8-vertical audit & 3-source sync (`4–6` `sp-cold-eyes` units) + `apply all` | `CLOSED` -> `apply` |
| `/sp-debug [scope]` | Hypothesis Matrix `H1..Hk` + Sibling Sweep -> test -> surgical fix | `CLOSED` -> `apply` |
| `/sp-refactor [scope]` | Behavior-preserving refactor (`1–2` moves/wave) -> `apply`/`apply all` | `CLOSED` -> `apply` |
| `/sp-ship [scope]` | 7-point release gate, secret/dead-code scan, rollback, E2E, `PLAN.md` cleanup | `CLOSED` -> `apply` |

## Wave Autopilot (`scripts/sp-wave-runner.py`)

Run via **`/sp-build all`** or **`apply all`** (after `/sp-sync` or `/sp-refactor`):
1. **Fresh Worker (`<= 25` turns):** Parses `[ ]` stages in `docs/PLAN.md`; runs [agents/sp-wave-worker.md](agents/sp-wave-worker.md) with fast targeted tests only.
2. **External Gate & Auto-`[x]`:** Runs `sp-verify.py` + `Gate-Full` (`gate_timeout=120`s default, deferring E2E to `/sp-ship`), marks `[x]` only after the gate passes, retries once with `retry_model` (`"pro"` when `worker_model="flash"`, else `worker_model`), and halts on repeat failure or `BLOCKER`.
3. **WIP Commits & Final Sync:** Commits `wip(<Stage>)` off `main`/`master` (no `git push`), then runs read-only `sp-cold-eyes` (`sync_model="flash"`, `worker_model="flash"` defaults) on existing changed files since the run started; the final sync is skipped for tiny deltas (`<=2 files, <80 lines`; `force_final_sync` overrides).

Flags: `--model flash|pro|inherit`, `--no-commit` (disable WIP commits), `--no-sync` (skip final `/sp-sync`).

## Scripts & Self-Checks

- **Modules (`11`):** `_sp_common.py`, `_sp_audit_tools.py`, `_sp_context.py`, `_sp_repomap.py`, `_sp_symbols.py`, `_sp_waves.py`, `sp-audit-prep.py`, `sp-context.py`, `sp-guard.py`, `sp-verify.py`, `sp-wave-runner.py`.
- **Self-Check:** `python3 -B -m unittest discover -s tests -p "test_*.py" -v` and `python3 -B scripts/sp-verify.py . --strict-budgets --full-scan`.
- **One-shot `/sp-sync` pre-check:** `python3 -B scripts/sp-audit-prep.py digest <repo_root> --lens <lens>` (verify, dead-code, outline, crosscut, optional anchors in one bounded report).

## Chat Cadence (`NEW CHAT` vs `CONTINUE`)

- **`CONTINUE`:** Q&A on `Q01..QNN`, answering `'apply'` / `'apply all'` in the same phase, or a small fix inside the current active stage (`< 120K` context).
- **`NEW CHAT`:** after `/sp-blueprint`, after `/sp-plan` (never run `/sp-build` on top of planning context), after every completed `/sp-build Stage-N`, after `/sp-ship` compaction, or when context exceeds `~120K` / after heavy E2E debugging.
- **Autopilot:** prefer `/sp-build all` for 2+ unchecked stages so each stage runs in a fresh worker context without manual chat switching.
- **Telemetry compare:** `python3 -B benchmarks/compare_sessions.py --latest 10 --only-builds --repo <repo>`.
