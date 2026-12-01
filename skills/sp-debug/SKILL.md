---
name: sp-debug
description: Root-cause Hypothesis Matrix, sibling sweep, failing regression test, and surgical fix. Skip for very simple tasks (use plain chat).
---

# /sp-debug [scope]

1. **Phase 1 — Root-Cause Proof & Sibling Sweep (`Gate: CLOSED`)**:
   - **Zero-Guessing Law**: NEVER propose or edit code before proving root cause with verbatim `file:line` evidence.
   - **Pointer Map First**: run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-context.py <repo_root> --focus "<files open in editor or attached via @>" --kw "<user keywords, else 2-3 likely identifiers>" --text "<symptom>"`; read only its `DEF`/`file:line` windows. On `Confidence: WEAK|NONE`, inspect the appended Repo Map (at most 1 scoped `rg -l` on a likely candidate), and if still ambiguous ask the user for one hint (component, screen or file) instead of widening the search. Never read the same file range twice (the guard warns on unchanged re-reads); re-read only after an edit.
   - Trace symptom, `git log`/`diff`, and SSOT Spec/ADR invariants.
   - Build **Hypothesis Matrix (`H1..Hk`)**: `Hypothesis | Prediction | Read-Only Check | Verdict (PROVEN/REFUTED)` using read-only checks, static tools, or `<artifactDir>/scratch/` repros.
   - **Sibling Sweep**: Once `PROVEN`, run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-audit-prep.py crosscut <repo_root>` and search sibling modules in the same vertical for the identical bug class.
   - **Retry Stop-Loss**: If the symptom persists after an `apply`, do NOT redo discovery: reuse the prior matrix, mark the refuted hypothesis, test only new hypotheses, and ask for one concrete observation before any edit. Suggest `Chat: NEW CHAT` if context is large.
   - **Temp-Log Escape Hatch**: Request confirmation (`Gate: OPEN`) only if static trace + scratch repros cannot isolate a timing/hook race; track and remove 100% of temp logs before finish.
   - Resolve contract forks via Question Ledger; else present Root-Cause Proof + siblings + minimal fix plan and ask `'apply'`.
2. **Phase 2 — Regression Test & Fix (`Gate: OPEN` on `'apply'`)**:
   - Write a failing regression test first (`[UNIT]`/`[INT]`/`[E2E]`), fix root + siblings (strip temp logs), run `Gate-Full` + `sp-verify.py <repo_root>`, update `AGENTS.md`, output `Change report`, close to `Gate: CLOSED`.
