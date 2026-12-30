# Plan: Handoff UX — Soft Ready Prompt & Hard Auto-Spawn

Task: #11 — [Handoff UX: emit ready-to-paste prompt on soft context threshold and auto-spawn new chat on hard ceiling](https://github.com/vakulkin/spec-pipeline/issues/11)
Tier: SLICE
Repo: `spec-pipeline` (`Project-Code: SP`)

## Stage-1 [x] — PreInvocation Context Threshold Messaging, Handoff Protocol & Rules

- **Spec / ADR IDs:** `BR-019`, `BR-016`, `BR-017`, `API-003`, `INV-001`, `INV-002`, `ADR-008`
- **Verticals:** `INT`, `PERF`, `ARC`, `TST`
- **Target files (prod — 3):**
  - `scripts/_sp_session_hooks.py:229-325` (`_build_context_notice`) — keep file `<= 685 LOC` (hard test cap in `tests/test_plugin_meta.py`; currently `684 LOC`):
    - `warn` (`120K-199K`, `enableAutoHandoff=True`): update `action_md` and `handoff_msg` so the agent finishes the active step cleanly and proactively outputs a ready-to-paste handoff prompt (fenced block using `references/handoff.md` template) for a clean new chat (while retaining `scripts/sp-handoff.py{model_flag}` and `references/handoff.md` references). Preserve `enableAutoHandoff=False` legacy behavior (`legacy_msg = ""`, `"NEW CHAT (or run /compact)"` in `user_markdown`).
    - `high` (`200K-399K`, `enableAutoHandoff=True`) and `critical` (`>= 400K` or `compacts > 0`, `enableAutoHandoff=True`): escalate `action_md` and `handoff_msg` to a mandatory directive to automatically spawn a new chat via `scripts/sp-handoff.py{model_flag}` per `references/handoff.md` and return the clickable `[Title](conversation://<id>)` link (not merely suggest a handoff). Preserve 1-time-per-bucket debounce (`ctxNotifiedBucket`) and `CHECKPOINT` read-dedup reset.
  - `references/handoff.md:1-35` (`## Hybrid Thresholds`, `## Compact file:line Prompt Template`) — keep `<= 2200 B` and ASCII-only (`ord(ch) < 128`); preserve required tokens (`execute`, `pause`, `120K-199K`, `200K+`, `scripts/sp-handoff.py`, `GitHub Issue`):
    - Soft window (`120K-199K`): finish active step cleanly and proactively output a ready-to-paste handoff prompt (fenced block using the compact template) so the user can launch a clean chat and attach files if needed.
    - Hard ceiling (`200K+` / `400K+`): mandatory automatic new-chat spawn via `scripts/sp-handoff.py` (not just a suggestion) returning clickable `[Title](conversation://<id>)`.
  - `rules/AGENTS.md:1-9` — keep `<= 1800 B` (currently `1795 B`), no frontmatter, no Cyrillic; preserve all tested tokens (`references/briefing.md`, `Explain-Mode`, `Gate-Fast`, `Also useful now:`, `NEW CHAT`, `CONTINUE`, `persisted`, `handed off`, `anchor`, `[#<N>](url)`, `never bare`), tighten minor phrasing to include the compact context handoff rule (`120K-199K` ready-to-paste handoff prompt; `200K+` mandatory auto `sp-handoff.py`).
- **Target files (tests — 2):**
  - `tests/test_session_and_handoff.py:305-445` (`TestSessionAndHandoff.test_pre_invocation_thresholds_debounce_and_subagent_skip`, `test_pre_invocation_auto_handoff_disabled_fallback_and_policy_merge`) `[UNIT][INT]` — assert soft-threshold (`120K-199K`) emits proactive ready-to-paste handoff prompt instructions (and stays silent on `systemMessage` when `enableAutoHandoff=False`), and hard-ceiling (`200K+` and `400K+`) emits mandatory automatic `scripts/sp-handoff.py` spawn directive + `[Title](conversation://<id>)` link requirement while preserving per-bucket debouncing.
  - `tests/test_plugin_meta.py:179-205` (`TestPluginMetaAndCohesion.test_v4_structure_budgets_and_stale_ref_hygiene`) `[UNIT]` — assert `references/handoff.md` (`<= 2200 B`, ASCII) specifies soft ready-to-paste prompt + mandatory hard-ceiling auto-spawn and `rules/AGENTS.md` (`<= 1800 B`) includes the context handoff rule.
- **Gates:**
  - `Gate-Fast`: `python3 -B -m unittest tests/test_session_and_handoff.py tests/test_plugin_meta.py -v`
  - `Gate-Full`: `python3 -B -m unittest discover -s tests -p "test_*.py" -v && python3 -B scripts/sp-verify.py . --strict-budgets --full-scan`
- **Human Check:**
  - Confirm `PreInvocation` at `120K-199K` explicitly tells the agent to emit a ready-to-paste handoff prompt after finishing the active step.
  - Confirm `PreInvocation` at `200K+` and `400K+` mandates automatic `scripts/sp-handoff.py` execution and returning `[Title](conversation://<id>)`.
  - Confirm `scripts/_sp_session_hooks.py <= 685 LOC`, `references/handoff.md <= 2200 B` (ASCII), and `rules/AGENTS.md <= 1800 B`.
  - Confirm `enableAutoHandoff=false` legacy fallback and per-bucket debouncing remain unchanged.

## Stage-2 [x] — Spec & Operator Docs Alignment

- **Spec / ADR IDs:** `BR-019`, `API-005`, `ADR-008`
- **Verticals:** `INT`, `ARC`, `TST`
- **Target files (prod/docs — 3):**
  - `docs/SPEC.md:67-68` (`BR-019` rule and acceptance criteria) — align `BR-019` with the two-tier contract (soft `120K-199K` proactive ready-to-paste handoff prompt guidance; `200K+` / `400K+` mandatory auto-spawn via `scripts/sp-handoff.py` returning `[Title](conversation://<id>)`); keep `<= 20480 B`.
  - `docs/GUIDE.md:209-225` (`5.1 Context Governor & Auto Context Handoff`) — update `120K - 199K`, `200K - 399K`, and `>= 400K` bullets to accurately describe soft-window proactive ready-to-paste handoff prompts and hard-ceiling mandatory `sp-handoff.py` auto-spawn (preserve all required tokens checked by `test_phase1_skills_docs_and_project_code_cohesion`).
  - `README.md:55` (`Context Governor & Auto Context Handoff` bullet) — align summary wording with `docs/SPEC.md` and `docs/GUIDE.md` while preserving all required Phase 1 doc terms.
- **Target files (tests — 1):**
  - `tests/test_plugin_meta.py:424-478` (`TestPluginMetaAndCohesion.test_phase1_skills_docs_and_project_code_cohesion`) `[UNIT]` — verify `docs/SPEC.md`, `docs/GUIDE.md`, and `README.md` reflect soft ready-to-paste handoff prompt and hard-ceiling mandatory auto-spawn wording.
- **Gates:**
  - `Gate-Fast`: `python3 -B -m unittest tests/test_plugin_meta.py -v`
  - `Gate-Full`: `python3 -B -m unittest discover -s tests -p "test_*.py" -v && python3 -B scripts/sp-verify.py . --strict-budgets --full-scan`
- **Human Check:**
  - Confirm `docs/SPEC.md` (`BR-019`), `docs/GUIDE.md` (Section 5.1), and `README.md` match the runtime behavior implemented in Stage-1.
  - Confirm zero stale `user_markdown notice only` claims remain for `enableAutoHandoff=true` soft-window behavior.
  - Confirm `Gate-Full` passes with zero `sp-verify.py` failures or budget violations.
