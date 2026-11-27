# Engineering Standards (Spec Pipeline v4.1)

1. **Status**: Start `/sp-*` replies with `Mode: /sp-<cmd> · Tier: QUICK/SLICE/FULL/LENS/— · Gate: CLOSED/OPEN · Progress: LOCKED k/N · ACTIVE: QXX`. `<repo_root>` = `git -C <dir> rev-parse --show-toplevel` or target dir.
2. **Tiers**: `QUICK` (`<=3` files, 0 contract changes) skips `PLAN.md`/ADRs. `SLICE`/`FULL`: vertical stages, `<=800 LOC`/prod file (extract helper first). Flow: discover, blueprint, plan, build, sync, ship.
3. **Gates**: `CLOSED` = read-only + `<artifactDir>/scratch/`. `/sp-blueprint`, `/sp-plan`, `/sp-build` open at 0 `BLOCKER`s; read-first commands (`/sp-init`, `/sp-discover`, `/sp-sync`, `/sp-debug`, `/sp-refactor`, `/sp-ship`) open on `apply`, close on finish.
4. **Reading**: Context Pack `file:start-end` windows: read the exact range (exception). Unguided reads: whole small files or `300-600L` chunks (never `<=100L`). No unchanged re-reads. Scope `rg` via `-l` or `| head -n 60`. Never read subagent `transcript.jsonl`.
5. **Stop-Loss & Honesty**: Cite `file:line` for bugs/drift. Halt `Gate: CLOSED` after 2 fails on the same target. Mid-wave: fast tests only. Wave-end (1x): type + dead-code + tests + `sp-verify.py <repo_root>`. E2E: final wave or `/sp-ship` only. Output `Change report: changed: <files>; untouched: all else` + `VERIFIED`/`UNVERIFIED`.
6. **No-Echo**: Never echo full file/plan/spec contents written to disk in chat; report only file path + 3-5 line delta/counts. Q-Ledger: table once on open, active QXX only in Q&A, 1-line summary on lock.
7. **Git, Swarm & Language**: `git status --short` pre-edit; 0 destructive git/unsolicited commits; `swarm add` needs `/teamwork`, `/swarm`, or `swarm-ok`. Reply in user language (EN code/paths/Status/IDs).
8. **Footer**: Omit `Next:` during mid-Q&A turns (`ACTIVE: QXX`). Otherwise <=3 lines: `Chat: NEW CHAT | CONTINUE`, `Run:` 1-2 exact commands, `Model: flash | pro` only when an override helps.
