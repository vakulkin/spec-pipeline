#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SP_TARGET_DIR="${SP_TARGET_DIR:-$HOME/.gemini/config/plugins/spec-pipeline}"
SP_BACKUP_DIR="${SP_BACKUP_DIR:-$HOME/.gemini/antigravity/sp-data/backups}"
SP_SKIP_GATE="${SP_SKIP_GATE:-0}"
MAX_BACKUPS=5
DRY_RUN=0
CHECK_ONLY=0
ROLLBACK=0

usage() {
  cat <<'EOF'
Usage: scripts/deploy-local.sh [--dry-run] [--check] [--rollback] [-h|--help]

Operator-only local deploy for spec-pipeline.
Runs Gate-Full, saves a timestamped backup (retaining newest 5), syncs
repository files to SP_TARGET_DIR via rsync -av --delete, and writes
.deploy-meta.json atomically.

Modes:
  --check     Read-only drift check against SP_TARGET_DIR (skips Gate-Full).
              Exits 0 (SYNCED) on zero diffs, 2 (DRIFT) on diffs or missing target.
  --rollback  Restore newest spec-pipeline-* backup (skips Gate-Full).
              Combine with --dry-run to preview without modifying SP_TARGET_DIR.
  --dry-run   Preview deploy or rollback without making changes.

Environment overrides:
  SP_TARGET_DIR  Default: $HOME/.gemini/config/plugins/spec-pipeline
  SP_BACKUP_DIR  Default: $HOME/.gemini/antigravity/sp-data/backups
  SP_SKIP_GATE   Set to 1 to skip Gate-Full (default: 0)
EOF
}

fail() {
  printf 'deploy-local: %s\n' "$1" >&2
  exit 1
}

validate_safe_dir() {
  local label="$1"
  local val="$2"
  if [[ -z "$val" || "$val" == "/" || "$val" == "$HOME" ]]; then
    fail "refusing unsafe $label: '$val'"
  fi
  case "$val" in
    *hooks.json*|*agy-security-guard*)
      fail "refusing protected security path for $label: '$val'"
      ;;
  esac
}

check_mcp_uchg() {
  local target_mcp="$SP_TARGET_DIR/mcp_config.json"
  [[ -e "$target_mcp" ]] || return 0
  local flags=""
  if [[ "$(uname -s)" == "Darwin" ]]; then
    if command -v stat >/dev/null 2>&1; then
      flags="$(stat -f '%Sf' "$target_mcp" 2>/dev/null || true)"
    fi
    if [[ -z "$flags" ]] && command -v ls >/dev/null 2>&1; then
      flags="$(ls -lO "$target_mcp" 2>/dev/null | awk '{print $5}' || true)"
    fi
  fi
  case ",$flags," in
    *,uchg,*)
      fail "target file is immutable (uchg): $target_mcp -- run: chflags nouchg \"$target_mcp\""
      ;;
  esac
}

write_deploy_meta() {
  python3 - "$REPO_ROOT" "$SP_TARGET_DIR" <<'PY'
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

repo_root = Path(sys.argv[1])
target_dir = Path(sys.argv[2])

version = "unknown"
plugin_json = repo_root / "plugin.json"
if plugin_json.is_file():
    try:
        data = json.loads(plugin_json.read_text(encoding="utf-8"))
        val = data.get("version")
        if isinstance(val, str) and val.strip():
            version = val.strip()
    except (OSError, json.JSONDecodeError):
        pass

git_sha = "unknown"
dirty = False
try:
    sha_res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if sha_res.returncode == 0 and sha_res.stdout.strip():
        git_sha = sha_res.stdout.strip()
    st_res = subprocess.run(
        ["git", "-C", str(repo_root), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=False,
    )
    if st_res.returncode == 0:
        dirty = bool(st_res.stdout.strip())
except OSError:
    pass

file_count = 0
for _root, _dirs, files in os.walk(target_dir):
    for name in files:
        if name == ".deploy-meta.json" or name.startswith(".deploy-meta.json.tmp"):
            continue
        file_count += 1

meta = {
    "version": version,
    "gitSha": git_sha,
    "dirty": dirty,
    "deployedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "fileCount": file_count,
}

meta_path = target_dir / ".deploy-meta.json"
fd, tmp_name = tempfile.mkstemp(prefix=".deploy-meta.json.tmp.", dir=str(target_dir))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_name, 0o644)
    os.replace(tmp_name, meta_path)
except Exception:
    try:
        os.unlink(tmp_name)
    except OSError:
        pass
    raise
PY
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --check)
      CHECK_ONLY=1
      shift
      ;;
    --rollback)
      ROLLBACK=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'deploy-local: unknown argument: %s\n' "$1" >&2
      exit 1
      ;;
  esac
done

if [[ "$CHECK_ONLY" -eq 1 && "$ROLLBACK" -eq 1 ]]; then
  fail "--check and --rollback are mutually exclusive"
fi

validate_safe_dir "SP_TARGET_DIR" "$SP_TARGET_DIR"
validate_safe_dir "SP_BACKUP_DIR" "$SP_BACKUP_DIR"

rsync_excludes=(
  --exclude=.git
  --exclude=.vscode
  --exclude=__pycache__
  --exclude=.pytest_cache
  --exclude=.DS_Store
  --exclude=docs/PLAN.md
  --exclude=.deploy-meta.json
)

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  if [[ ! -d "$SP_TARGET_DIR" ]]; then
    printf 'DRIFT (missing target: %s)\n' "$SP_TARGET_DIR"
    exit 2
  fi
  drift_out="$(rsync -rcn --delete --itemize-changes "${rsync_excludes[@]}" "$REPO_ROOT/" "$SP_TARGET_DIR/")"
  if [[ -z "$drift_out" ]]; then
    printf 'SYNCED\n'
    exit 0
  fi
  drift_count="$(printf '%s\n' "$drift_out" | awk 'NF {count++} END {print count+0}')"
  printf 'DRIFT (%d files differ)\n' "$drift_count"
  printf '%s\n' "$drift_out"
  exit 2
fi

if [[ "$ROLLBACK" -eq 1 ]]; then
  if [[ ! -d "$SP_BACKUP_DIR" ]]; then
    fail "no backups found in '$SP_BACKUP_DIR'"
  fi
  newest_backup=""
  IFS= read -r newest_backup < <(find "$SP_BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'spec-pipeline-*' | LC_ALL=C sort -r) || true
  if [[ -z "$newest_backup" ]]; then
    fail "no spec-pipeline-* backup found in '$SP_BACKUP_DIR'"
  fi
  check_mcp_uchg
  rollback_args=(-av --delete)
  if [[ "$DRY_RUN" -eq 1 ]]; then
    rollback_args+=(--dry-run)
    printf '[dry-run] would restore %s/ -> %s/\n' "$newest_backup" "$SP_TARGET_DIR"
  else
    mkdir -p "$SP_TARGET_DIR"
    printf 'deploy-local: restoring %s/ -> %s/\n' "$newest_backup" "$SP_TARGET_DIR"
  fi
  rsync "${rollback_args[@]}" "$newest_backup/" "$SP_TARGET_DIR/"
  exit 0
fi

check_mcp_uchg

if [[ "$SP_SKIP_GATE" != "1" ]]; then
  printf 'deploy-local: running Gate-Full in %s\n' "$REPO_ROOT"
  (
    cd "$REPO_ROOT"
    python3 -B -m unittest discover -s tests -p "test_*.py" -v
    python3 -B scripts/sp-verify.py . --strict-budgets --full-scan
  )
fi

if [[ -d "$SP_TARGET_DIR" ]]; then
  stamp="$(date -u +"%Y%m%dT%H%M%SZ")"
  backup_path="$SP_BACKUP_DIR/spec-pipeline-$stamp"
  if [[ -e "$backup_path" ]]; then
    for n in $(seq 1 999); do
      seq_str="$(printf "%03d" "$n")"
      candidate="$SP_BACKUP_DIR/spec-pipeline-${stamp}-${seq_str}"
      if [[ ! -e "$candidate" ]]; then
        backup_path="$candidate"
        break
      fi
    done
  fi
  if [[ -e "$backup_path" ]]; then
    fail "could not allocate unique backup directory in '$SP_BACKUP_DIR'"
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] would back up %s -> %s and retain newest %d backups in %s\n' \
      "$SP_TARGET_DIR" "$backup_path" "$MAX_BACKUPS" "$SP_BACKUP_DIR"
  else
    mkdir -p "$backup_path"
    rsync -a "$SP_TARGET_DIR/" "$backup_path/"
    count=0
    while IFS= read -r entry; do
      [[ -z "$entry" ]] && continue
      count=$((count + 1))
      if [[ "$count" -gt "$MAX_BACKUPS" ]]; then
        case "$entry" in
          "$SP_BACKUP_DIR"/spec-pipeline-*)
            rm -rf -- "$entry"
            ;;
        esac
      fi
    done < <(find "$SP_BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'spec-pipeline-*' | LC_ALL=C sort -r)
  fi
fi

rsync_args=(
  -av
  --delete
  "${rsync_excludes[@]}"
)

if [[ "$DRY_RUN" -eq 1 ]]; then
  rsync_args+=(--dry-run)
  printf '[dry-run] would sync %s/ -> %s/\n' "$REPO_ROOT" "$SP_TARGET_DIR"
else
  mkdir -p "$SP_TARGET_DIR"
fi

rsync "${rsync_args[@]}" "$REPO_ROOT/" "$SP_TARGET_DIR/"

if [[ "$DRY_RUN" -eq 0 ]]; then
  write_deploy_meta
fi
