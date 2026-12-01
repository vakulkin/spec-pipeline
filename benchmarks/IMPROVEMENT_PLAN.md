# Spec Pipeline Improvement Plan & Benchmark Tracker

## Baseline Snapshot (`v4.2.0`, 2026-12-01)

Captured across 8 Phase 2A sessions (`discover+plan`, `Stage-1a` aborted, `Stage-1`..`Stage-6` snapshot):

| Scope | Turns | Uncached Input | Cache Read | Output | Key Waste Signal |
| :--- | ---: | ---: | ---: | ---: | :--- |
| Completed Build Avg (`Stage-1..5`) | 45.8 | 613.0K | 5.97M | 66.7K | `Stage-1` 79 turns, `Stage-4` 2 hook denials |
| `discover+plan` (`453f87a7`) | 54 | 611.1K | 5.23M | 90.9K | 22 turns (`393.8K` uncached) shrinking `PLAN.md` |
| All 8 Sessions Snapshot | 347 | 4.46M | 43.40M | 489.2K | `sp-context` empty=2, dropped `--focus`=3 |

## 4-Stage Fix Roadmap

1. **Stage 1 — Baseline & Harness (`benchmarks/`)**: Freeze `baseline-v4.2.0.json` and `compare_sessions.py`.
2. **Stage 2 — `sp-guard.py`**: Detect `pnpm`/`yarn`/`bun`/`pytest`/`phpunit`/`go test` targeted runs; reset `dirtyWrite` after a successful `sp-verify.py` shell run so Stop-hook never duplicates verification.
3. **Stage 3 — `sp-context.py`, `_sp_context.py`, `_sp_symbols.py`, Skills**:
   - Support space- or comma-separated `--focus` paths.
   - Extract `SCREAMING_SNAKE_CASE`, `kebab-case`, and `SEC-###` IDs; allow 4+ char domain words in `NL_WORD_RE`.
   - Prioritize `SPEC-DEF`/`ADR-DEF` doc definitions over test/plan mentions; filter lockfiles in `_git_changed`.
   - Append compact `build_repomap(..., budget=1200)` fallback on weak/empty results and cache `load_tags`.
4. **Stage 4 — `sp-verify.py`, `sp-audit-prep.py`, `_sp_common.py`, `_sp_waves.py`**:
   - Activate `--strict-budgets` vs 25% soft-over warning in non-strict mode.
   - Reorder `digest` outline so `Monolith Symbol Index` and CLI tools precede compact SSOT counts.
   - Raise `match_experience_cards` defaults (`max_cards=3, max_chars=3600`) and prioritize prose-triggered cards.
   - Handle `&&` chains in `needs_phpstan_debug_retry` and guard WIP `git add` against `.env*` / `*.tmp`.

## Target KPIs & Next-Run Comparison

- `0` false `sp-guard` denials on `pnpm`/`yarn`/`bun`/`pytest`/`phpunit`
- `0` dropped `--focus` files and `0` empty `sp-context` packs
- `Monolith Symbol Index` always visible inside `sp-audit-prep.py digest`
- `<= 30` turns/stage and `>= 30%` reduction in uncached waste

Run after the next multi-stage session batch:

```bash
python3 -B benchmarks/compare_sessions.py --latest 5
```
