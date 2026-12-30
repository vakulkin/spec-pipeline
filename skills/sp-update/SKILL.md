---
name: sp-update
description: Run AI-dev radar, skeptical harness audit, telemetry review, and Antigravity release delta.
---

# /sp-update [all|radar|audit|tokens|releases|eval] [--latest N] [--repo <name>] [--since YYYY-MM-DD] [--check-models] [--portfolio]

1. **Scope (`Gate: CLOSED`)**: Read-only audit of `spec-pipeline` itself; never modify client project files. Default mode is `all`.
2. **Collect Signals (`sp-update.py` + `search_web`)**:
   - Run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-update.py --mode <mode> --latest <N> --fetch` (supports `--mode eval` for versioned telemetry deltas, `--check-models` for live `CreateConversation` model drift checks also included in `--mode audit`, `--portfolio` with optional `--portfolio-roots` for read-only local repo checks, plus `--repo <name>`, `--since <date>`, or `--with-tests`; automatically prunes `guard-state-*.json` older than `30` days in `${PLUGIN_DATA}`; re-run outside sandbox if `brain_dir` or feeds are blocked).
   - For `all` or `radar`, also run `search_web` for the `Search-Only Sources` printed by the script (`Terminal-Bench`, `OWASP GenAI Agentic Security`, and `Anthropic Engineering` fallback if its mirror errored), strictly scoped to updates after `lastCheckedDate`.
3. **Skeptical Audit & ROI Filter**:
   - For every Radar item, explain what changed in 1-2 plain-language sentences and classify as `Apply | Watch | Already covered | Skip` with concrete reasoning for Antigravity + `spec-pipeline`.
   - Before proposing ANY plugin edit, verify it against actual plugin code, platform docs, and top-session root-cause columns (`Prompts`, `Max1P`, `Sw`, `CtxN`), plus `Harness Audit` and `Unused skills`.
   - Explicitly list rejected or YAGNI ideas in a 1-line `Skipped (YAGNI / already handled):` note.
4. **Report & State Refresh**:
   - Output 4 compact blocks: (1) Antigravity Delta, (2) AI-Dev Radar (delta since `lastCheckedDate`), (3) Harness Audit & Telemetry, (4) Verified Proposals.
   - Persist mutable check state via `sp-update.py --mode radar --mark-checked` (writes only to `~/.gemini/antigravity/sp-data/last-update.json`, never `~/.gemini/config`).
   - Apply plugin code edits only on explicit `'apply'`. End with `Next: Chat: CONTINUE` (unpersisted proposals awaiting decision), `Run: apply` or `/sp-tasks add`, when proposals remain unpersisted (if context `>= 120K`, persist via `/sp-tasks add` or `scripts/sp-handoff.py` first); use `Next: Chat: NEW CHAT` only when state is persisted (e.g., `last-update.json` refreshed, edits applied, or GitHub Issue `#<N>` created) or no edits are proposed (explicit anchor: refreshed state or `#<N>`; format every GitHub Issue mention in `Next:` as clickable `[#<N>](url)` + short title / concise user-language summary, never bare `#<N>`), `Also useful now: /sp-tasks list` · `/sp-sync all`.
