---
name: sp-plan
description: Split SLICE/FULL work into wave-capped vertical stages in docs/PLAN.md.
---

# /sp-plan [scope]

1. **Tier Guard**: Skip `docs/PLAN.md` for `QUICK` (`<= 3` files, 0 contract changes) and go directly to `/sp-build` or `/sp-debug`.
2. **Write `docs/PLAN.md` (`<= 16 KB`)**: At `0` `BLOCKER`s, enter `Gate: OPEN`:
   - If `AGENTS.md`, `docs/DECISIONS.md`, or static type / dead-code validators are missing, make bootstrapping them Step 1 of `Stage-1` and record `Gate-Fast:` / `Gate-Full:` (plus optional `MCP:` plugins) in `AGENTS.md`.
   - Derive target files via `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-context.py <repo_root> --no-confidence --focus "<open/attached files>" --text "<scope>"` and detect `> 800 LOC` files via `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-audit-prep.py outline <repo_root>`.
   - Split into cohesive vertical stages `## Stage-1 [ ] .. ## Stage-N [ ]`, capped at **`<= 5` prod files (hard max `6`), `<= 8` affected test files, `<= 6` findings, and `<= 25` turns per stage** (zero forward-stage test deps; split broad cross-cutting test updates into a dedicated follow-up stage). Schedule helper extraction first if any target file is `> 800 LOC`.
   - Organize planned tests by domain/module (grouped by domain/module in the repo's unit/int/e2e suites), tagged `[UNIT]`/`[INT]`/`[E2E]`. Defer browser E2E to the final stage / `/sp-ship`.
   - Per stage include only: (a) Exact target prod + test file paths (`file:start-end` or key symbol anchors from `sp-context.py` so wave workers avoid blind searches) & Spec/ADR IDs, (b) Applicable verticals (`DOM/UI/INT/DAT/ARC/PERF/SEC/TST`, prune `N/A`), (c) 2-Level Gate commands, (d) 3–5 line Human Check.
3. **Verify**: Run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-verify.py <repo_root>`, output `Change report`, close to `Gate: CLOSED`. End with `Next: Chat: NEW CHAT`, `Run: /sp-build all` (autopilot) or `/sp-build Stage-1`.
