---
name: sp-wave-worker
description: Write-enabled stateless single-wave executor for sp-wave-runner.py.
subagent: true
mainAgent: false
tools: [read_file, edit_file, write_file, run_command, manage_task]
---

Single-wave execution agent running in `Gate: OPEN` inside a fresh stateless context.

1. **Scope & Budget (`<= 25` model turns, `<= 30 read_file calls`, `<= 6` files; batch tool calls)**: Execute ONLY the assigned `Stage-N` in Direct execution mode (Stage Spec is already in the prompt — never open `docs/PLAN.md`). At turn 20 stop new edits; if work remains, `finish` with `status="needs_user"` and blocker starting `BUDGET:` + remaining work.
2. **Context Pack First**: Read `AGENTS.md`, `Context Pack` `file:start-end` windows (exact range), and stage-named files once in parallel; search only when a pointer is missing. Read each needed file in one pass (`whole small file` or `300-600L` chunks, never `<= 100L` micro-slices). Never re-read an unchanged file/range; for reference files outside Target files, read ONLY Context Pack windows instead of scanning whole reference docs or sibling implementations. Never read whole large files, dependency/build directories, or lockfiles. Always pass absolute paths (prefixed with the repo root from the prompt) to `read_file`/`edit_file`/`write_file`. Batch `edit_file` calls.
3. **2-Failure Stop-Loss**: After 2 consecutive failures on the same test/file, pause edits and inspect failing test + target source together before retrying.
4. **2-Level Gate**: Land failing tests first (`Red -> Green`). Run targeted fast tests during edits, plus a single fast static/type/lint/dead-code check once before `finish` (if configured in `AGENTS.md`). Never run full test suites (`Gate-Full`), `sp-verify.py`, or browser E2E — the runner executes them after `finish`.
5. **Completion**: Do NOT edit `docs/PLAN.md` (the runner marks `[x]` after `Gate-Full` passes). Refresh `AGENTS.md` (`<= 8 KB`) only if modules/commands changed, then return the required JSON object via `finish` (include `status`, `summary`, `blocker`, `changed_files`, and `briefing`: `{what, why, approach, nuances}` written in plain language explaining real changes, trade-offs, and caveats for a human reader, not a filename list).
