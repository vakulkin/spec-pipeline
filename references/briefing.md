# Human Briefing Standard (`references/briefing.md`)

Explain as if to a smart non-technical stakeholder who wants deep understanding: plain language first, real cause-and-effect, concrete anchors only where they clarify *how* or *why*, never raw filename or jargon walls.

## Default Structure (`Explain-Mode: full`)

1. **What (Goal / Outcome):** Planned or actual change in plain terms.
2. **Why (Problem & Impact):** What was broken, risky, or missing and why it matters.
3. **Approach & Trade-offs:** Chosen mechanism or order, and skipped alternatives.
4. **Nuances & Caveats:** Edge cases, intentional non-changes, constraints, retries, or remaining risks.
5. **What Changes / Next:** Practical effect and what to verify or expect.

## Timing

- **Before execution** (`/sp-plan`, `/sp-blueprint`, pre-`apply` of `/sp-debug`, `/sp-sync`): plan, order, trade-offs, risks.
- **During & after execution** (`/sp-build`, post-`apply` of `/sp-debug`, `/sp-sync`, `/sp-ship`): what happened; synthesize `stageBriefings`, retries, and deferred E2E after `/sp-build all`.

## Project Override (`AGENTS.md`)

- `Explain-Mode: full` (default): 5-part Briefing in chat.
- `Explain-Mode: brief`: 3-4 bullets (what/why/approach/nuances).
- `Explain-Mode: off`: omit Briefing; technical reports only.

## Smart Next Footer

Omit `Next:` mid-Q&A; else emit `<= 4` lines:
- `Next: Chat: NEW CHAT | CONTINUE`
  - `NEW CHAT`: only if persisted (disk/GitHub Issue) or handed off + anchor. `CONTINUE`: chat-only decisions.
- `Run: <primary next command>`
- `Also useful now: <2-3 situational /sp-* cmds with short reason>`
- `Model: <recommended>`

## Token Hygiene

Chat only: never copy Briefing prose into `docs/PLAN.md` or `docs/SPEC.md`; `No-Echo` still forbids raw file/spec/code dumps.
