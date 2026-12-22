---
name: sp-update
description: Analyze spec-pipeline token efficiency, self-checks, and Antigravity release delta.
---

# /sp-update [all|tokens|releases] [--latest N] [--repo <name>]

1. **Scope (`Gate: CLOSED`)**: Read-only audit of the `spec-pipeline` plugin itself; never modify client project files. Default mode is `all`.
2. **Telemetry & Plugin Self-Check (`all` | `tokens`)**:
   - Run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-update.py --mode <mode> --latest <N>` (add `--repo <name>` when scoped, `--with-tests` when verifying plugin changes).
   - Highlight role spend (`main` vs `worker` vs `sub`), `msC%`, `Cold%`, top token burners (`>= 120K` ctx), genuine `Dup` vs `CmpDup` (post-compact), `/compact` counts, `/sp-*` command usage, and `sp-verify.py` status.
3. **Antigravity Release Delta (`all` | `releases`)**:
   - Read `config/last-update.json` date/version from the script output, then fetch `https://antigravity.google/api/releases.json` and check the delta in `https://antigravity.google/docs/changelog.md` plus recent announcements via `search_web` (`domain: "antigravity.google"` or official announcements).
   - Classify each relevant change as `Apply | Skip | Already covered`.
4. **Report & Gate**:
   - Output 3 compact blocks: (1) Antigravity Delta, (2) Token & Efficiency Report + Self-Check, (3) Proposed Plugin Changes.
   - Apply edits to `spec-pipeline` only on explicit `'apply'` (and refresh `config/last-update.json`). End with `Next: Chat: NEW CHAT` when closing.
