---
name: sp-build
description: Implement a slice, QUICK fix, or autonomous multi-wave autopilot (/sp-build all).
---

# /sp-build [stage|all|scope]

1. **Pre-Flight**: Run `git status --short`; read `AGENTS.md`, active `docs/PLAN.md` stage, and scoped Spec/ADR IDs; build a pointer map via `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-context.py <repo_root> --no-confidence --focus "<open/attached files>" --text "<stage files/keywords>"` and read only its windows. Halt (`Gate: CLOSED`) on `BLOCKER`s/conflicts; else enter `Gate: OPEN`.
2. **Autopilot (`/sp-build all [--no-commit] [--no-sync] [--model flash|pro|inherit]` or `apply all`)**:
   - For multiple `[ ]` stages and `0` `BLOCKER`s, invoke `run_workflow` with `ScriptPath` = `~/.gemini/config/plugins/spec-pipeline/scripts/sp-wave-runner.py`, `Args={"repo_root": "<repo_root>", "auto_commit": "off" if --no-commit else "auto", "run_final_sync": false if --no-sync else true}` (forwarding `"worker_model"` / `"sync_model"` when set; defaults: `worker_model="flash"`, `retry_model="pro"` when `worker_model="flash"` else `worker_model`, `gate_timeout=120`), `Description="Execute pending PLAN.md waves"`.
   - Runner executes each `[ ]` stage (`<= 6` files unless `allow_oversize`) in a fresh `sp-wave-worker`, runs `Gate-Full` + `sp-verify.py`, marks `[x]` only on pass, commits `wip(<Stage>)` off `main`/`master`, and runs a final scoped `/sp-sync`.
3. **Single-Wave Build (`80/20`)**:
   - Ensure `AGENTS.md` records project static/dead-code validators.
   - Cap wave at `<= 25` turns (`<= 6` files, `<= 800 LOC`/prod file). Land failing tests first (`Red -> Green`) in `[UNIT]`/`[INT]`/`[E2E]` suites; run fast tests only mid-wave.
4. **End-of-Wave Verify**: Run `Gate-Full` + `sp-verify.py <repo_root>` once, mark stage `[x]`, refresh `AGENTS.md` (`<= 8 KB`), output `Change report`, close to `Gate: CLOSED`. End with `Next: Chat: NEW CHAT`, `Run: /sp-build Stage-(N+1)` (or `/sp-ship` when all stages are `[x]`).
