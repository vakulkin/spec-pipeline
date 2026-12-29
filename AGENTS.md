# AGENTS.md

## Project & Stack
- **Name:** `spec-pipeline` (`v5.3.0`) — Contract-first Antigravity harness plugin.
- **Project-Code:** `SP`
- **Stack:** Zero-dependency Python 3 (`21` scripts in `scripts/`, `<= 800 LOC` each) + Markdown skills (`9` in `skills/`), agents (`2` in `agents/`), rules (`rules/AGENTS.md <= 1800 B`), references (`references/verticals.md <= 2200 B`, `references/briefing.md <= 1800 B`, `references/handoff.md <= 2200 B`), hooks (`hooks.json`), lazy MCP config (`mcp_config.json`), and schedule sidecar (`sidecars/sp-radar/sidecar.json`).
- **Tracker-Deploy:** `standard`

## Safety Boundaries
- Installed plugin path (`~/.gemini/config/plugins/spec-pipeline/`) is write-protected by `agy-security-guard` (`~/.gemini/config/hooks.json`).
- Stage automated edits outside `~/.gemini/config/` (e.g., `<artifactDir>/scratch/`) and apply manually.
- Never commit secrets, personal macOS paths (`/Users/<name>/`), emojis, Cyrillic text, or banned legacy tokens (`tests/test_scripts.py` enforces all hygiene checks).
- Manual Git policy: do not push or force-rewrite history without explicit user approval.

## Canonical Paths & Docs
- **Overview:** `README.md`
- **Full Operator Manual:** `docs/GUIDE.md`
- **Plugin Manifest:** `plugin.json` (`version: "5.3.0"`, `<= 3` `suggestedPrompts`)
- **Tracker Helper:** `scripts/sp-tasks.py` (per-repo GitHub Issues via `gh` CLI; temporary migrator `scripts/migrate-sheets-to-github.py`)
- **Guard Policy:** `config/guard-policy.json`
- **Release Baseline:** `config/last-update.json`
- **MCP Dashboard:** `mcp_config.json` (`"eager": false`, `scripts/sp-mcp-dashboard.py`)
- **Radar Sidecar:** `sidecars/sp-radar/sidecar.json` (`builtin: "schedule"`)
- **Local-Deploy:** `scripts/deploy-local.sh` -> `~/.gemini/config/plugins/spec-pipeline`
  - Operator-only: runs `Gate-Full`, keeps newest `5` backups in `~/.gemini/antigravity/sp-data/backups/`, syncs via `rsync -av --delete` with atomic `.deploy-meta.json` stamp, supports `--check` and `--rollback`, and checks macOS `uchg` on `mcp_config.json`.
- **Test Suite:** `tests/test_scripts.py` (unit & regression suite)

## Verification Gates
- **Gate-Fast:** `python3 -B -m unittest discover -s tests -p "test_*.py" -v`
- **Gate-Full:** `python3 -B -m unittest discover -s tests -p "test_*.py" -v && python3 -B scripts/sp-verify.py . --strict-budgets --full-scan`
