# Engineering Standards (Spec Pipeline)

1. **Status**: Start `/sp-*` with `Mode: /sp-<cmd> · Tier: QUICK|SLICE|FULL|LENS · Gate: CLOSED|OPEN` (+`· Progress: LOCKED k/N`|`· ACTIVE: QXX`). `<repo_root>` = git toplevel or target.
2. **Tiers & Gates**: `QUICK` (`<=3` files, 0 contracts) skips `PLAN.md`/ADRs. `SLICE`/`FULL`: vertical stages, `<=800 LOC`/file. `CLOSED`=read-only+`scratch/`; write cmds open at 0 `BLOCKER`s; read-first open on `apply`, close on finish.
3. **Reading**: Context Pack `file:start-end` exact; else small files or `300-600L` chunks (no `<=100L`); 0 re-reads. Scope searches (`rg -l`|`head -n 60`); skip deps/build/lock & `transcript.jsonl`.
4. **Gates**: Cite `file:line`; halt `Gate: CLOSED` after 2 fails/target. Mid-task: `Gate-Fast` (0 full test/build). `>6` tests: `invoke_subagent`(`flash`)|`run_workflow`. Wave-end: validators+tests+`sp-verify.py`. E2E: final wave|`/sp-ship`. Emit `Change report:` + `VERIFIED`/`UNVERIFIED`.
5. **Briefing**: No raw dumps (path+delta). On `plan`/`blueprint`/`build`/`debug`/`sync`/`ship`, read `references/briefing.md` & add Briefing (`Explain-Mode: full|brief|off`). Q-Ledger: table once, active `QXX`, 1-line lock.
6. **Git & Footer**: `git status --short` pre-edit; 0 destructive/unsolicited git; `swarm add` needs `/teamwork`|`/swarm`|`swarm-ok`. User lang (EN code/IDs). Omit `Next:` mid-Q&A; else <=4L: `Chat: NEW CHAT` (persisted/handed off+anchor)|`CONTINUE`, `Run:`, `Also useful now:`, `Model:`.
7. **Auto-Route & Triage**: Plain task asks (non-Q&A/ops) route: bug->`/sp-debug`; `QUICK`->`/sp-build`; `SLICE`->`/sp-plan`->`build`->`ship`; `FULL`->`/sp-discover`->`blueprint`->`plan`->`build`->`ship`. On task end, if GitHub tracker set (`sp-tasks.py list`), show 1 urgent + top 3 picks (`#<N>`, Tier, why).
