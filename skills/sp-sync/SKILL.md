---
name: sp-sync
description: Unified 8-vertical audit & Spec/UI/Code + T-Ref reconciliation via Cold-Eyes subagents.
---

# /sp-sync [all|arch|db|sec|qa|ui|perf|sync|refactor] [scope] [--model flash|pro|inherit]

1. Read `~/.gemini/config/plugins/spec-pipeline/references/verticals.md` (`Gate: CLOSED`).
2. **Deterministic Pre-Checks**: Run ONE command: `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-audit-prep.py digest <repo_root> --lens <lens>`. Delegate mechanical dead code to `AGENTS.md` validators.
3. **Select Lenses (Auto-Prune `N/A`)**: Default `all`. Always run `arch` (`ARC/DOM`), `sec` (`SEC`), `qa` (`TST`); add `db` (`DAT`) if storage/schema/boundary validation exists; `ui` (`UI/INT`) if frontend UI exists; `perf` (`PERF`) if queries/lists/tables/search/render exist; `sync` (`Spec`/`UI`/`Code` + `T-Ref`) if any SSOT spec exists. For `refactor`, enforce **Zero External Behavior Change**: scan `> 800 LOC` monoliths, dead code, duplicate constants/helpers, mixed IO + logic, and test organization; emit an atomic `1–2` move/wave `Stage-1..N` plan (`Move 1` lands characterization tests on unmodified code).
4. **Unit-Scoped Sequential `sp-cold-eyes` (`4–6` units max, ONE at a time)**:
   - Before each unit, build a scoped pointer map via `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-context.py <repo_root> --no-git --no-confidence --text "<unit files/keywords>"` and pass ONLY that map, the unit's `crosscut` slice, assigned files, direct shared imports, SSOT anchors, and Monolith Symbol Index (`<= 150L`/lookup).
   - If `[scope]` > `10` files or `8k` LOC, split into vertical units (`<= 8–10k` LOC/unit; **hard cap `4` units for single lens, `6` for `all`**). Run units sequentially, passing each next unit a `<= 1 KB` digest of earlier findings.
   - **Model Routing**: Pass `Model="flash"` for `ui`/`qa`/`perf`/`arch`/`db`/`sync`/`refactor`/`all`, `Model="pro"` only for `sec` (unless `--model` overrides); orchestrator re-verifies every `P0/P1`. Cap at `<= 8` turns and `<= 25 read_file` calls/unit.
   - For `qa`/`all`, pass only a compact PASS/FAIL summary + last `<= 2 KB` of error output; invoke passive `browser` smoke only if requested or given a preview URL. Enforce **Observable Behavior Floor**, **Zero-Invention Law**, and **`Observed Risks`** quarantine.
5. **Verify & Act**:
   - Re-verify `P0/P1` via bounded `read_file` (`±20L`), deduplicate root causes, and output: Scorecard + active sources/dead-code status, confirmed `P0/P1/P2` findings (`ID | Priority | Status | Verticals | file:line | Evidence | Fix`; `sec` `P0/P1` MUST include **PoC**), `Observed Risks`, wave-capped stage plan (`<= 5` findings inline; else write `docs/PLAN.md` `<= 16 KB` and print findings + 1-line stage count), and Question Ledger for trade-offs.
   - On `'apply all'` (`Gate: OPEN`, `0` `BLOCKER`s), invoke `run_workflow` with `ScriptPath` = `~/.gemini/config/plugins/spec-pipeline/scripts/sp-wave-runner.py` (pass `ScriptPath` directly; NEVER `read_file` `sp-wave-runner.py`), `Args={"repo_root": "<repo_root>", "auto_commit": "auto", "run_final_sync": true}` (optional `worker_model`/`sync_model`). On single-wave `'apply'`, land failing tests first (`Red -> Green`), fix under 2-Level Gate, output `Change report`, close to `Gate: CLOSED`.
