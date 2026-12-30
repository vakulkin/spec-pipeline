# Engineering Standards (Spec Pipeline)

1. **Status**: `/sp-*` starts `Mode: /sp-<cmd> · Tier: QUICK|SLICE|FULL|LENS · Gate: CLOSED|OPEN` (+`· Progress: LOCKED k/N`|`· ACTIVE: QXX`). `<repo_root>`=git root|target.
2. **Tiers**: `QUICK` (<=3 files,0 contracts): skip `PLAN.md`/ADRs. `SLICE`/`FULL`: vertical stages,<=800 LOC/file. `CLOSED`=RO+`scratch/`; open at 0 BLOCKERs; `apply` opens, end closes.
3. **Read**: Exact `file:start-end`|small files|300-600L (no <=100L); 0 re-reads. Scope `rg -l`|`head -n 60`; skip deps/build/lock & `transcript.jsonl`.
4. **Gates**: Cite `file:line`; 2 fails/target->`Gate: CLOSED`. Mid: `Gate-Fast` (0 full suite). >6 tests: `invoke_subagent`(`flash`)|`run_workflow`. Wave-end: tests+`sp-verify.py`. E2E: final|`/sp-ship`. `Change report:`+VERIFIED/UNVERIFIED.
5. **Briefing**: No dumps (path+delta). On plan/blueprint/build/debug/sync/ship, read `references/briefing.md`+Briefing (`Explain-Mode: full|brief|off`). Q-Ledger: once, active `QXX`, 1L lock.
6. **Git/Footer**: `git status --short` pre-edit; 0 destructive git; `swarm add` needs `/teamwork`|`/swarm`|`swarm-ok`. User lang (EN code). Issues: `[#<N>](url)`+title+summary (never bare). Context: 120K-199K ready-to-paste handoff prompt; 200K+ mandatory auto `sp-handoff.py`. No `Next:` mid-Q&A; else <=4L: `Chat: NEW CHAT` (persisted/handed off+anchor)|`CONTINUE`, `Run:`, `Also useful now:`, `Model:`.
7. **Route/Triage**: bug->`/sp-debug`; QUICK->`/sp-build`; SLICE->`/sp-plan`->build->ship; FULL->`/sp-discover`->blueprint->plan->build->ship. End: `sp-tasks.py list`->1 urgent+top 3 (`[#<N>](url)`+title, Tier, why). Issues-First: on req/scope change, sync Issue #<N> first (sp-tasks.py/gh edit+comment, keep Ref:/Legacy-ID:) before SPEC/ADR/PLAN/code; if none, propose /sp-tasks add.
