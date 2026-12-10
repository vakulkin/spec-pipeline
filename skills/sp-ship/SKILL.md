---
name: sp-ship
description: 7-point pre-release gate, secret/dead-code scan, rollback plan, and PLAN.md cleanup.
---

# /sp-ship [scope]

1. **Resolve Scope (`Gate: CLOSED`)**: Run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-verify.py <repo_root> --strict-budgets --full-scan`, `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-audit-prep.py crosscut <repo_root> --lens sec`, and `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-audit-prep.py dead-code <repo_root>`. In git repos, inspect `git status --short --branch` and `git diff HEAD` + untracked (`@{upstream}..HEAD` / `HEAD~1..HEAD` fallback if clean).
2. **7-Point Release Gate (All 8 Verticals)**:
   1. **Spec / UI / Code Parity & Present-State Docs**: Zero silent drift against SSOT (`docs/SPEC.md`, `docs/specs/*.md`, `spec.html`, `docs/DECISIONS.md`); `AGENTS.md`, `README.md`, and Spec docs describe current state affirmatively.
   2. **Backward Compatibility & Rollout Safety (`DAT`/`DOM`)**: Keys, caches, schemas, migrations, payloads, and `INV`/SSoT bounds hold.
   3. **Diff Hygiene, Cohesion & Secret Scan (`SEC`/`ARC`)**: Zero debug dumps, raw secrets, dead code (via `AGENTS.md` static/dead-code validators), temp caches, unflagged `> 800 LOC` files, or duplicated magic constants.
   4. **Executed Standard Gate (`TST`)**: Project static/dead-code validators, unit/int/E2E suites, and `sp-verify.py --strict-budgets` executed once; split `VERIFIED` vs `UNVERIFIED`.
   5. **Operational & Performance Safety (`ARC`/`PERF`/`INT`)**: Locks, timeouts, stale-epoch/TOCTOU guards, `<50ms`/debounce/pagination budgets, unset-option defaults.
   6. **Open Risks & Blockers**: Zero unresolved `P0/P1` `Observed Risks` or critical regressions.
   7. **2–3 Step Rollback Plan**: Reversible steps (`git revert` or state/backup/cache restore).
3. **Verdict & Compaction**: Output 7-line Scorecard, confirmed findings (`P0/P1/P2`), Rollback Plan, and **`VERDICT: SHIP`** (`0` `P0/P1` + verified gates) or **`VERDICT: BLOCKED`**. When `SHIP` and `docs/PLAN.md` is 100% `[x]`, offer `'apply'` (`Gate: OPEN`; `Next: Chat: CONTINUE`, `Run: apply`) to delete `docs/PLAN.md`, refresh `AGENTS.md`, run `sp-verify.py <repo_root> --strict-budgets --full-scan`, output `Change report`, close to `Gate: CLOSED`, and end with `Next: Chat: NEW CHAT`. When `BLOCKED`, close to `Gate: CLOSED` and end with `Next: Chat: NEW CHAT`, `Run: /sp-build <stage>` or `/sp-debug` (never mix implementation fixes into the `/sp-ship` chat).
