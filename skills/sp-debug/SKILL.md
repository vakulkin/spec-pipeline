---
name: sp-debug
description: Root-cause Hypothesis Matrix, sibling sweep, failing regression test, and surgical fix.
---

# /sp-debug [scope]

1. **Phase 1 — Root-Cause Proof & Sibling Sweep (`Gate: CLOSED`)**:
   - **Zero-Guessing Law**: NEVER propose or edit code before proving root cause with verbatim `file:line` evidence.
   - Trace symptom, `git log`/`diff`, and SSOT Spec/ADR invariants.
   - Build **Hypothesis Matrix (`H1..Hk`)**: `Hypothesis | Prediction | Read-Only Check | Verdict (PROVEN/REFUTED)` using read-only checks, static tools, or `<artifactDir>/scratch/` repros.
   - **Sibling Sweep**: Once `PROVEN`, search sibling modules in the same vertical for the identical bug class.
   - **Temp-Log Escape Hatch**: Request confirmation (`Gate: OPEN`) only if static trace + scratch repros cannot isolate a timing/hook race; track and remove 100% of temp logs before finish.
   - Resolve contract forks via Question Ledger; else present Root-Cause Proof + siblings + minimal fix plan and ask `'apply'`.
2. **Phase 2 — Regression Test & Fix (`Gate: OPEN` on `'apply'`)**:
   - Write a failing regression test first (`[UNIT]`/`[INT]`/`[E2E]`), fix root + siblings (strip temp logs), run `Gate-Full` + `sp-verify.py <repo_root>`, update `AGENTS.md`, output `Change report`, close to `Gate: CLOSED`.
