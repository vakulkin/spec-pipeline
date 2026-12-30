# Conversation Handoff Protocol (`references/handoff.md`)

Spawn a clean Antigravity conversation with compact context instead of letting a long chat degrade. Keep 9 commands in `skills/`.

## Hybrid Thresholds

- `120K-199K` tokens (soft window): finish the active step cleanly and proactively output a ready-to-paste handoff prompt (fenced block using the compact template below) so the user can launch a clean chat and attach files if needed.
- `200K+` / `400K+` tokens (hard ceiling): stop new multi-file edits after the active step; mandatory automatic new-chat spawn via `scripts/sp-handoff.py` (not a suggestion), returning clickable `[Title](conversation://<id>)`.
- Chat-only decisions at `>= 120K`: persist via `scripts/sp-handoff.py` or GitHub Issue (`#<N>`) before opening a new chat.
- Manual trigger: hand off at any size when asked for a new chat.

## Handoff Modes

- `execute`: next conversation starts immediately on the listed command or stage (for example `/sp-build Stage-N` or a verified fix step).
- `pause`: next conversation presents the transferred state, open questions, and risks first, then waits for user confirmation before editing.

## Prefix-Match-Safe CLI Flow

1. Write the handoff prompt via `write_file` to `<artifactDir>/scratch/handoff-prompt.md`.
2. Run `sp-handoff.py` with `--prompt-file` so the command has no inline `$VAR` shell expansion (the script reads `ANTIGRAVITY_LS_ADDRESS`, `ANTIGRAVITY_CSRF_TOKEN`, `ANTIGRAVITY_PROJECT_ID`, and `ANTIGRAVITY_CONVERSATION_ID` from `os.environ`):
   `python3 -B <plugin_root>/scripts/sp-handoff.py --title "Stage-N: <goal>" --prompt-file <artifactDir>/scratch/handoff-prompt.md --archive-source`
3. Never print or copy `ANTIGRAVITY_CSRF_TOKEN`. If HTTP 403 or connection refused occurs inside the sandbox, retry once with `BypassSandbox=true`.
4. Print the emitted `[Title](conversation://<id>)` link in chat.

## Compact `file:line` Prompt Template

```markdown
Mode: execute | pause
Repo: <repo_root>
Goal: <1-line objective>
Anchors:
- <path:start-end> - <why it matters>
State: <last command/test result; open blockers; Gate: CLOSED|OPEN>
Next: <exact command or first step>
```
