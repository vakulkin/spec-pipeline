---
name: sp-build
description: Implement a slice, QUICK fix, or autonomous multi-wave autopilot (/sp-build all).
---


# /sp-build [stage|all|scope]

1. **Pre-Flight**: Run `git status --short` and `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-preflight.py <repo_root>` (add `--stage <Stage-N>` for single-stage builds); if MCPs or required files are missing, report them with `customization://` links and pause (`Gate: CLOSED`) until resolved. Read `AGENTS.md`, active `docs/PLAN.md` stage, and scoped Spec/ADR IDs; build a pointer map via `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-context.py <repo_root> --no-confidence --focus "<open/attached files>" --text "<stage files/keywords>"` and read only its windows. Halt (`Gate: CLOSED`) on `BLOCKER`s/conflicts; else enter `Gate: OPEN`.
2. **Autopilot (`/sp-build all [--no-commit] [--no-sync] [--model flash|pro|inherit]` or `apply all`)**:
   - For multiple `[ ]` stages and `0` `BLOCKER`s, invoke `run_workflow` with `ScriptPath` = `~/.gemini/config/plugins/spec-pipeline/scripts/sp-wave-runner.py` (pass `ScriptPath` directly; NEVER `read_file` `sp-wave-runner.py`), `Args={"repo_root": "<repo_root>", "auto_commit": "off" if --no-commit else "auto", "run_final_sync": false if --no-sync else true}` (forwarding `"worker_model"` / `"sync_model"` when set; defaults: `worker_model="flash"`, `retry_model="pro"` when `worker_model="flash"` else `worker_model`, `gate_timeout=120`), `Description="Execute pending PLAN.md waves"`.
   - Runner executes each `[ ]` stage (`<= 6` files unless `allow_oversize`) in a fresh `sp-wave-worker`, runs `Gate-Full` + `sp-verify.py`, marks `[x]` only on pass, commits `wip(<Stage>)` off `main`/`master`, and runs a final scoped `/sp-sync`.
   - **Post-Runner Handoff (Zero Tail Debugging)**: Once `sp-wave-runner.py` returns (completed, halted, or `unverifiedE2eStages` non-empty), summarize completed waves, `unverifiedE2eStages`, and `finalSyncSummary`, close to `Gate: CLOSED`, and end with `Next: Chat: NEW CHAT` (recommend `/sp-debug` for P0/P1 sync drifts or perf tuning, `/sp-build <halted-stage>` for a halted wave, or `/sp-ship` for deferred E2E). Never run multi-turn E2E/perf debugging or bulk drift rewrites inside the same orchestrator chat (at most 1 trivial `<= 2`-file fix when context is still low).
3. **Single-Wave Build (`80/20`)**:
   - Ensure `AGENTS.md` records project static/dead-code validators.
   - Cap wave at `<= 25` turns (`<= 6` files, `<= 800 LOC`/prod file). Land failing tests first (`Red -> Green`) in `[UNIT]`/`[INT]`/`[E2E]` suites; run fast targeted tests only mid-wave (prefer `WaitMsBeforeAsync=10000` so fast checks complete synchronously without background-wakeup cache resets).
4. **End-of-Wave Verify**: Run `Gate-Full` once (plus `sp-verify.py <repo_root>` only if not already in `Gate-Full`), mark stage `[x]`, refresh `AGENTS.md` (`<= 8 KB`), output `Change report`, close to `Gate: CLOSED`. End with `Next: Chat: NEW CHAT`, `Run: /sp-build Stage-(N+1)` (or `/sp-ship` when all stages are `[x]`).
