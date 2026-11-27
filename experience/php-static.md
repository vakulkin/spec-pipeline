# Stack Card: PHP / WordPress Static Analysis & Runtime Guards

- **Parent Signature Parity (`PHP2439`)**: Configure `phpstan` (`level >= 5`) with `scanDirectories` / stubs covering real framework classes, traits, and test doubles so covariant return types or mismatched mock overrides fail statically.
- **Sandbox Worker Sockets**: When sandbox blocks `phpstan` parallel TCP sockets between workers, run `vendor/bin/phpstan analyse --debug --no-progress` or disable parallel processes in the local scratch `.neon` config.
- **Dead Code & Scope Linting**: Pair type analysis with `phpcs` (`VariableAnalysis` + `SlevomatCodingStandard` unused uses, variables, closure `use`, dead `catch`) and `php-cs-fixer fix --dry-run --diff` across both `src/` and `tests/`.
- **WordPress Runtime Traps**: Never cache `WP_Error`/`5xx` responses as valid data; avoid unbounded `posts_per_page => -1` and unindexed `wp_postmeta` EAV scans; call targeted `wp_cache_delete` (never global flushes / `alloptions` bloat) on direct SQL writes; audit `wp_ajax_nopriv_*` hooks for capability/nonce/IDOR bypass.
- **Clean Zero-Dep Option**: Keep `.neon` / `phpcs.xml` and isolated Composer binaries inside `<artifactDir>/scratch/validators/` whenever the repo forbids dev dependencies.
