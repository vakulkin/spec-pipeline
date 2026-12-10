---
name: sp-refactor
description: Behavior-preserving structural refactoring, SSoT cleanup, and test organization.
---

# /sp-refactor [scope]

Invariant: **Zero External Behavior Change** (`Target: CODE/TESTS/DOCS`, SSOT contracts untouched unless exposing a pre-existing bug).

1. **Phase 1 — Analyze & Pin (`Gate: CLOSED`)**:
   - Run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-verify.py <repo_root>` and `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-audit-prep.py dead-code <repo_root>`; scope via `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-context.py <repo_root> --no-confidence --focus "<open/attached files>" --text "<refactor target>"`.
   - Scan `[scope]` (`research` with `Model="flash"` and `<= 25 read_file` calls if `> 8` files or `> 4k` LOC; start from `sp-audit-prep.py` / `rg`, never read the whole repo) for `> 800 LOC` files, mixed IO + pure logic, duplicated magic constants (`1 fact = 1 place`), duplicated async debounce/lock logic, fragmented chronological tests / duplicated test helpers, and legacy-diff doc echoes.
   - Run baseline tests + `AGENTS.md` validators once; flag missing seam tests (`[UNIT]`/`[INT]`/`[E2E]`). Output wave-capped **Atomic Move Plan** (`Stage-1 .. Stage-N`, **`1–2` moves / `<= 25` turns** per wave; `Move 1` lands characterization tests on unmodified code). Ask `'apply'` or `'apply all'`.
2. **Phase 2 — Split & Verify (`Gate: OPEN` on `'apply'` / `'apply all'`)**:
   - On `'apply all'` with multiple waves, write `## Stage-1 [ ] .. ## Stage-N [ ]` to `docs/PLAN.md` and run `run_workflow` with `~/.gemini/config/plugins/spec-pipeline/scripts/sp-wave-runner.py` (`Args={"repo_root": "<repo_root>", "auto_commit": "auto", "run_final_sync": true}`, optional `worker_model`/`sync_model`).
   - On single-wave `'apply'`, land characterization tests before prod edits, run fast tests mid-wave, and run `Gate-Full` + `sp-verify.py <repo_root>` once at wave end. Refresh `AGENTS.md` module map if files changed.
   - Report `LOC / file-size delta` + `Zero-Behavior-Drift Verification`, output `Change report`, close to `Gate: CLOSED`.
