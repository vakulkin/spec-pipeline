# Stack Card: SQLite WASM & OPFS Architecture

- **Storage & Fallback**: Prefer `opfs-sahpool` in dedicated Worker for Chromium desktop performance, with explicit non-persistent `:memory:` banner fallback for private/Incognito sessions without OPFS locks.
- **Trigger & Schema Hardening**: Enable `PRAGMA foreign_keys = ON; PRAGMA trusted_schema = 0;`, track schema migrations via `PRAGMA user_version`, and register deterministic custom UDFs (`UNICODE_LOWER`, `FOLD_TEXT`) before installing `CREATE TRIGGER` statements.
- **Query Plan Gate**: Validate critical filter/sort queries against `:memory:` fixtures using `EXPLAIN QUERY PLAN` in Python `sqlite3` / tests to catch accidental full scans or `USE TEMP B-TREE`.
- **Single-Write Transactions**: Batch bulk keyword/token imports (`<= 1000` rows per transaction) in a single worker roundtrip rather than row-by-row async awaits.
