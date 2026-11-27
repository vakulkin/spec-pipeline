# 8 Engineering Verticals (Auto-Prune `N/A`)

`Lenses`: `arch` (`ARC`+`DOM`) | `db` (`DAT`) | `sec` (`SEC`) | `qa` (`TST`) | `ui` (`UI`+`INT`) | `perf` (`PERF`) | `sync` (`Spec`/`UI`/`Code`+`T-Ref`) | `all` (prune `N/A`).

- **`DOM`**: Business rules, bounds (`0`/`-1`/`NaN`/`MAX`/Unicode sort), duplicated constants, `80/20`, `DEAD_ELEMENT`/dead branches, legacy echoes. Delegate unused symbols to static validators.
- **`ARC`**: Single-owner state, override parity, `>800 LOC` splits, worker/IPC serialization (unwrap proxies), stale-epoch checks, unmount/scope TOCTOU, locks/eviction, swallowed errors, timeouts, no network in tx, idempotency, never cache errors.
- **`DAT`**: Schema/trigger/query parity, filter/join/sort indexes (`NULL`/tie-break), no leading-wildcard scans, atomic CAS/locks (no RMW), tx atomicity, deadlocks, fail-closed import/RPC validators, cache races, reversible migrations.
- **`UI`**: `0`/empty, `1`/sparse, overflow/truncation, breakpoints, exact copy, CLS, numeric alignment, frame-0 loading without empty/onboarding flash.
- **`INT`**: Native controls (0 nested buttons), visible focus, physical vs char hotkeys, input guards, focus-trap + LIFO `Escape` + restore, Pointer/Key/Touch parity, submit/blur locks, draft retention, overlay cleanup on scope switch, no duplicate listeners.
- **`PERF`**: `<50ms` UI budget (no `O(N*M)` loops, heavy regex, or deep clones on UI thread), virtualization/bounded paging (keyset over deep offsets), zero `N+1` queries, debounced filters, no duplicate mount fetches/hidden watchers, bounded caches, timer/listener cleanup.
- **`SEC`**: AuthN/AuthZ/CSRF/IDOR (roles, origin/CSP, tenant isolation), XSS/injection (0 raw HTML sinks/eval), export formula/CRLF guards, URL/SSRF/redirect, prototype-pollution, path/deserialization, rate limits, replay, TOCTOU, bounded IDs, `O(L)` regex, secrets/PII. `P0/P1` `SEC` MUST cite `file:line`, vector, **PoC scenario**, and fix.
- **`TST` (`T-Ref`)**: Map claims to `[UNIT]`/`[INT]`/`[E2E]`. Flag `MISSING_TEST`, `STALE_TEST`/`FALSE_GREEN` (bypassed real paths, weak assertions, mock-only E2E claiming persistence, drifted doubles), `ORPHAN_TEST`. Never weaken failing tests.
