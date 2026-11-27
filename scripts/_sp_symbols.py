#!/usr/bin/env python3
"""Optional external code-intelligence adapter: universal-ctags (definitions for JS/TS, PHP, Python, Go, Ruby, Java, Rust...).

ast-grep was evaluated and intentionally NOT used: an identifier pattern skips property/member/method names, so
filtering `rg` hits with it silently drops real usages (false negatives).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from _sp_common import list_repo_files

CTAGS_EXCLUDES = (
    "node_modules", "vendor", "dist", "build", ".git", ".venv", "venv", "__pycache__", "coverage",
    "playwright-report", "test-results", "target", ".next", ".nuxt", "storage", "var/cache",
)
CTAGS_LANG_OFF = "-Markdown,-JSON,-HTML,-CSS,-Iniconf,-Ant,-Maven2,-Diff,-Man,-XML,-YAML,-Ctags,-Cargo,-SQL"
DEF_KINDS = {
    "function", "class", "method", "interface", "constant", "variable", "member", "enum", "enumerator", "type",
    "typedef", "struct", "trait", "namespace", "module", "field", "property", "alias", "macro", "const", "func",
}
MAX_TAGS = 60000

_ctags_bin: str | None | bool = False


def ctags_bin() -> str | None:
    """Path to a *Universal* ctags (macOS /usr/bin/ctags is BSD and unusable)."""
    global _ctags_bin
    if _ctags_bin is not False:
        return _ctags_bin  # type: ignore[return-value]
    found: str | None = None
    for cand in (shutil.which("universal-ctags"), "/opt/homebrew/bin/ctags", "/usr/local/bin/ctags", shutil.which("ctags")):
        if not cand or not Path(cand).exists():
            continue
        try:
            out = subprocess.run([cand, "--version"], capture_output=True, text=True, timeout=5, check=False).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        if "Universal Ctags" in out:
            found = cand
            break
    _ctags_bin = found
    return found


def load_tags(repo: Path, timeout: int = 30, files: list[str] | None = None) -> list[dict]:
    """Definition tags for .gitignore-aware candidate files via universal-ctags; [] when unavailable or no files."""
    binpath = ctags_bin()
    if not binpath:
        return []
    candidates = files if files is not None else list_repo_files(repo, skip_dirs=set(CTAGS_EXCLUDES))
    if not candidates:
        return []
    argv = [binpath, "-L", "-", "--output-format=json", "--fields=+nKS", f"--languages={CTAGS_LANG_OFF}", "-f", "-"]
    try:
        proc = subprocess.run(
            argv, cwd=str(repo), input="\n".join(candidates), capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    tags: list[dict] = []
    for line in proc.stdout.splitlines():
        if not line.startswith("{"):
            continue
        try:
            t = json.loads(line)
        except ValueError:
            continue
        if t.get("kind") in DEF_KINDS and t.get("name") and t.get("name") != "#":
            t["path"] = str(t.get("path", "")).removeprefix("./")
            tags.append(t)
            if len(tags) >= MAX_TAGS:
                break
    return tags
