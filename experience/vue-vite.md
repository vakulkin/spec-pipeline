# Vue 3 + Vite (lazy card)

- Large row/snapshot payloads: `shallowRef` (not deep `ref`) to avoid deep reactive proxying of thousands of rows.
- Worker/Comlink boundary: `toRaw()` before `structuredClone`/`postMessage`; proxies throw `DataCloneError`.
- XSS: never `v-html` with user/imported data; use text interpolation or a sanitizer behind one audited wrapper.
- Cleanup: `onBeforeUnmount`/`onUnmounted` must clear timers, `ResizeObserver`/listeners, `URL.createObjectURL`, in-flight requests.
- Stale responses: guard async loads with a sequence/epoch token checked before assigning state.
- Gates: `vue-tsc --noEmit` per solution `tsconfig.json` reference (a root `files: []` config checks nothing), `knip` for unused exports, `eslint --max-warnings=0`.
- `.vue` files: `<script setup lang="ts">`; keep each SFC <= 800 LOC, extract composables first.
