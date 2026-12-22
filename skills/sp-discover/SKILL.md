---
name: sp-discover
description: Extract requirements & forks (R/Q ledgers) or run an 8-vertical edge-case grill.
---

# /sp-discover [scope]

1. **Pre-Scan (`Gate: CLOSED`)**: Run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-context.py <repo_root> --no-confidence --focus "<open/attached files>" --text "<scope>"` and `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-audit-prep.py outline <repo_root>` first, then inspect `[scope]` (`research` with `Model="flash"` and `<= 25 read_file` calls if `> 8` files or `> 4k` LOC; use `rg` / targeted chunks instead of full-repo sweeps). Never ask what code or user input already settles.
   - **Missing Memory Bootstrap**: If `AGENTS.md` or `docs/DECISIONS.md` is missing, show a 5-line preview (stack, `Gate-Fast:`/`Gate-Full:`, optional `MCP:` plugins, validators) and create lean `AGENTS.md` (`<= 8 KB`, no frontmatter) + `docs/DECISIONS.md` (`<= 8 KB`) on `'apply'`, verified via `sp-verify.py <repo_root>`.
2. **Pick Mode**:
   - **Full Discovery** (new feature, broad audit, raw notes): output **2-Line Context Header** (`Core Goal`, `Launch Platform & Stack`) + compact **Extraction Ledger (`R01..RNN`)** (`ID | Axis / Area | Requirement / Repo Fact | Source | Status`; `<= 12 words/row` for `CLEAR` facts; expand only `NEEDS GRILL`, contradictions, and `NON-GOAL`) covering `Entity`, `Flow`, `Rule / Feature`, and `Non-Goal` (`CLEAR / NEEDS GRILL / NON-GOAL`), flagging `DUPLICATE` / SSoT contradictions early.
   - **Focused 8-Vertical Edge-Case Grill**: read `~/.gemini/config/plugins/spec-pipeline/references/verticals.md` and scan applicable verticals (`DOM`, `UI`, `INT`, `DAT`, `ARC`, `PERF`, `SEC`, `TST`, auto-pruning `N/A`) without speculative scope.
3. **Resolve Forks (Question Ledger `Q01..QNN`, `ID | Priority | Topic | Status | Decision`)**:
   - Print the compact table once on open. During Q&A show ONLY the active `QXX`; never reprint the table.
   - `BLOCKER`s: 1 per turn (`A/B/C`, `[Recommended]` first, `Other`). `DEFAULTABLE`s: 1 batch (`accept all` / overrides).
   - On `STATUS: ZERO AMBIGUITY LOCKED`, emit a 1-line summary: `Q01=A, Q02=B, ...`.
