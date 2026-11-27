---
name: sp-init
description: Bootstrap lean AGENTS.md, docs/DECISIONS.md, and static/dead-code validators.
---

# /sp-init [scope]

1. **Discovery (`Gate: CLOSED`)**: Inspect `[scope]`, `.git` root (git or non-git), dependency policy (in-repo vs zero-dep clean tree), existing SSOT spec (`docs/SPEC.md`, `docs/specs/*.md`, `spec.html`), and type/dead-code tools (`tsc`, `vue-tsc`, `knip`, `eslint`, `phpstan`, `ruff`).
2. **Preview & Gate**: Show a 5-line preview of files to create/merge (including static validator config placement); enter `Gate: OPEN` on `'apply'`. Never overwrite existing ADRs or rules.
3. **Write & Bootstrap (`Gate: OPEN`)**:
   - Configure static type/signature & mechanical dead-code validators and record exact `Gate-Fast:` and `Gate-Full:` commands in `AGENTS.md`.
   - Write `AGENTS.md` (`<= 8 KB`, no frontmatter, current-state facts: stack, SSOT path, commands, permanent boundaries, plain doc paths, `VERIFIED / UNVERIFIED`) and `docs/DECISIONS.md` (`<= 8 KB`, Nygard `ADR-001` table, `2–4` L/ADR). Create `SPEC.md`/`PLAN.md` only in `/sp-blueprint`/`/sp-plan`.
4. **Verify**: Run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-verify.py <repo_root>`, output `Change report`, close to `Gate: CLOSED`.
