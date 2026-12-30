---
name: sp-blueprint
description: Write/update Contract-Only SSOT spec (docs/SPEC.md, shards, spec.html) & ADRs.
---

# /sp-blueprint [scope]

1. **Gate Check**: Resolve `BLOCKER`s via Question Ledger (`Gate: CLOSED`) first, then enter `Gate: OPEN`. **Issues-First Change Sync**: On requirement, scope, or approach changes for a tracked task (`Tracker-Repo:`, `Tracker-Deploy:`, or GitHub `origin`), sync GitHub Issue `#<N>` via `/sp-tasks update` (preserving `Ref:`/`Legacy-ID:` + short delta comment) before editing `docs/SPEC.md` or `docs/DECISIONS.md`; if untracked, propose `/sp-tasks add`.
2. **Write Contract-Only SSOT**:
   - **Affirmative Current State**: State affirmatively what the system IS and DOES now; purge debate history, diff disclaimers, and deleted-feature echoes (`NG-###` strictly for permanent boundaries; the only exception is one `[RETIRED]` line per deleted ID so IDs are never reused).
   - Plain Contract Style: Active voice with explicit subject, strict modals only (must, must not, can, or If X, Y — never should/might/could/ideally), one canonical term per entity, <= 25 words per claim.
   - Shard `docs/SPEC.md` into index (`<= 6 KB`) + `docs/specs/<domain>.md` (`<= 16 KB` each) if `> 28 KB` (auto-shard at `> 20 KB` / `>= 4` domains).
   - Split rules into atomic claims (`1 line = 1 claim`); assign monotonic IDs (`BR`, `UI`, `DB`, `API`, `INV`, `NG`, `SEC`), mark retired IDs `[RETIRED]`, add testable `Acceptance:` covering applicable verticals + `[UNIT]`/`[INT]`/`[E2E]`, and enforce `1 fact = 1 place` (optional anchors: `// @spec ID`, `data-spec="ID"`).
3. **Update `docs/DECISIONS.md` (`<= 8 KB`)**: Append locked `ADR-###` rows (`2–4` lines/ADR).
4. **Verify**: Run `python3 -B ~/.gemini/config/plugins/spec-pipeline/scripts/sp-verify.py <repo_root> --strict-budgets`. Read `~/.gemini/config/plugins/spec-pipeline/references/briefing.md` and present a chat-only plain-language **Spec Briefing** explaining the locked contracts/ADRs, rationale, and nuances (honor `Explain-Mode:` in `AGENTS.md`). Output `Decisions applied` + `Change report`, close to `Gate: CLOSED`. End with `Next: Chat: NEW CHAT` (persisted in `docs/SPEC.md` and `docs/DECISIONS.md`), `Run: /sp-plan [scope]` (explicit anchor: `docs/SPEC.md` IDs or `#<N>`), `Also useful now: /sp-tasks add` (split deferred scope) or `/sp-discover` (new edge cases).
