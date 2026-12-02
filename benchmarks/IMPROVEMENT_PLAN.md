# Spec Pipeline Benchmark Tracker

## Telemetry Progress (`keywords`)

| Batch & Mode | Scope | Turns/St | Uncached/St | Cold% | CR/St | Denials | Empty Ctx |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline `v4.2.0` (manual) | Phase 2A (`Stage-1..5`) | 45.8 | 613.0K | ~50% | 5.97M | 2 | 2 |
| Autopilot (`sp-wave-runner`) | Phase 2B (`Stage-2..7`) | 34.1 | **390.0K** | **14%** | 6.24M | **0** | **0** |
| Manual fallback (runner halted) | Phase 2C (`Stage-1..6`) | 41.8 | 686.9K | 65% | 5.45M | 1 | 0 |

## Shipped Harness Improvements

1. **`sp-guard.py`**: Polyglot targeted test detection (`pnpm`/`yarn`/`bun`/`pytest`/`phpunit`/`go test`), doc-only edits skip `dirtySinceTargetedTest`, and Stop-hook resets `dirtyWrite` after `sp-verify.py`.
2. **`_sp_context.py` / `_sp_symbols.py`**: Space/comma `--focus`, `SPEC-DEF`/`ADR-DEF` prioritization, `SCREAMING_SNAKE`/`kebab-case`/`SEC-###` tokens, repo-map fallback, and mtime-invalidated ctags cache.
3. **`sp-verify.py` / `sp-audit-prep.py` / `_sp_common.py`**: `16 KB` soft `PLAN.md` budget (`--strict-budgets`), Monolith Symbol Index in `digest`, multi-card experience matching, chained PHPStan `--debug` retry.
4. **Autopilot & Prompt Hygiene**:
   - `_sp_waves.py`: Strip `&&`-chained `test:e2e` / `:e2e` / `playwright` segments and duplicate `sp-verify.py` from `Gate-Full`; defer `[E2E]` stages to `unverifiedE2eStages` (`/sp-ship`).
   - `sp-wave-runner.py`: Preserve error tail in `haltedDetail` instead of slicing the passing prefix.
   - `sp-build` / `sp-wave-worker.md`: Zero-tail handoff (`NEW CHAT` on halt/completion), `<= 30 read_file calls` single-pass reading, sync `WaitMsBeforeAsync=10000` fast tests.
5. **Telemetry (`compare_sessions.py`)**: Added `Command`, `Role` (`main`/`worker`/`sub`), `Cold%`, `--only-builds`, and `--repo <repo>` workspace filtering.

## Next-Run Check

```bash
python3 -B benchmarks/compare_sessions.py --latest 12 --only-builds --repo <repo>
```
