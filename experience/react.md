# React (lazy card)

- XSS: never `dangerouslySetInnerHTML` with user/imported data; sanitize behind one audited wrapper.
- `useEffect` cleanup: return a function that removes listeners, clears timers/observers, revokes object URLs.
- Async effects: create an `AbortController` per run, abort in cleanup, and ignore stale responses (request id/epoch check) before `setState`.
- Virtualized lists: avoid unstable inline refs (new objects/arrays/closures per render in row props); memoize row components and keep `key` stable.
- Do not deep-clone large state per update; use immutable updates on the changed path only.
- Next.js: keep secrets in server-only modules; never pass them to client components.
- Gates: `tsc --noEmit`, `eslint` (`react-hooks/exhaustive-deps` as error), `knip` for unused exports.
