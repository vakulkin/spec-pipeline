---
name: sp-build
description: Implement a slice, QUICK fix, or autonomous multi-wave autopilot (/sp-build all).
---

# /sp-build [stage|all|scope]

1. **Pre-Flight**: Check `git status --short`; read `AGENTS.md`, active `docs/PLAN.md` stage, and scoped Spec/ADR IDs (`300-600L` chunks). Halt (`Gate: CLOSED`) on `BLOCKER`s/conflicts; else enter `Gate: OPEN`.
2. **Autopilot (`/sp-build all [--no-commit] [--no-sync] [--model flash|pro|inherit]` or `apply all`)**:
   - For multiple `[ ]` stages and `0` `BLOCKER`s, invoke `run_workflow` with `ScriptPath` = `~/.gemini/config/plugins/spec-pipeline/scripts/sp-wave-runner.py`, `Args={"repo_root": "<repo_root>", "auto_commit": "off" if --no-commit else "auto", "run_final_sync": false if --no-sync else true}` (forwarding `"worker_model"` / `"sync_model"` when set; default `worker_model="flash"`), `Description="Execute pending PLAN.md waves"`.
    - Runner guards: per-repo lock (one runner at a time), skips stages already `[x]`, halts `stage_too_large` when a stage names `> 6` files (`max_files`/`allow_oversize`), runs one continuation worker after a `BUDGET:` stop (`max_continuations`), injects a deterministic `sp-context.py` pointer map into each stage prompt.
   - Runner executes each wave in a fresh `sp-wave-worker`, runs external `Gate-Full` + `sp-verify.py` + auto-`[x]` sync after `finish`, creates local `wip(<Stage>)` commits only off `main`/`master`, and runs a final scoped `/sp-sync` on changed files.
3. **Single-Wave Build (`80/20`)**:
   - Bootstrap missing type/dead-code validators first and record commands in `AGENTS.md`.
   - Cap wave at `<= 25` turns (`<= 6` files). Extract helper first if touched source `> 800 LOC`; reuse existing helpers and SSoT constants.
   - Land failing tests first (`Red -> Green`) in domain suites (`[UNIT]`/`[INT]`/`[E2E]`). Mid-wave: run ONLY targeted fast tests.
4. **End-of-Wave Verify**: Run full gate once (type + dead-code + tests + `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-verify.py <repo_root>`; browser E2E final stage/`/sp-ship` only). Mark stage `[x]`, refresh `AGENTS.md` (`<= 8 KB`), output `Change report`, close to `Gate: CLOSED`.
