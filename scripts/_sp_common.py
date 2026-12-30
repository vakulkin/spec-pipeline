#!/usr/bin/env python3
"""Shared deterministic utilities, SSoT constants, atomic IO, and CommonMark parsers."""

from __future__ import annotations

import fnmatch
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from _sp_shell import (  # noqa: E402, F401
    ANSI_RE, COMMAND_WRAPPERS, ENV_ASSIGN_RE, GIT_GLOBAL_FLAGS, GIT_GLOBAL_OPTS_WITH_ARG,
    JS_BROAD_ARGS, JS_TEST_FILTER_OPTS, JS_TEST_OPTS_WITH_ARG, JS_TEST_SUBCMDS,
    MAX_SHELL_DEPTH, NEGATION_PREFIX_RE, SHELL_NAMES, SHELL_SEPARATORS, SP_TRIM_OPTS_WITH_ARG,
    TARGETED_TEST_ARG_RE, WORKTREE_WIPE_PATHSPECS, _has_targeted_js_arg, _ran_sp_verify,
    _split_safe_segments, _to_text, detect_destructive_git, detect_test_command_kind,
    format_error_tail, is_affirmative_opt_in, run_safe_command, run_safe_command_detailed,
    shell_c_script, split_shell_segments, strip_command_wrappers,
)

# SSoT Memory & Cohesion Budgets
SINGLE_SPEC_CAP = 28672
SHARD_INDEX_CAP = 6144
SHARD_FILE_CAP = 16384
GOD_FILE_LOC_WARN = 800
MAX_FILE_READ_BYTES = 5 * 1024 * 1024
TIMEOUT_FILES_PER_STEP = 400  # repo size at which external-tool timeouts start to grow
TIMEOUT_MAX_FACTOR = 6.0


def find_ast_grep(repo_root: Path | None = None) -> str | None:
    """Locate ast-grep binary, rejecting shadow-utils /usr/bin/sg via --version probe."""
    nm_bin = (repo_root / "node_modules" / ".bin") if repo_root is not None else None
    for name in ("ast-grep", "sg"):
        candidates: list[str] = []
        if nm_bin is not None:
            local = nm_bin / name
            if local.is_file() and os.access(local, os.X_OK):
                candidates.append(str(local))
        found = shutil.which(name)
        if found and found not in candidates:
            candidates.append(found)
        for cand in candidates:
            if name == "ast-grep":
                return cand
            try:
                proc = subprocess.run([cand, "--version"], capture_output=True, text=True, timeout=2, check=False)
                if proc.returncode == 0 and "ast-grep" in ((proc.stdout or "") + (proc.stderr or "")).lower():
                    return cand
            except (OSError, subprocess.TimeoutExpired):
                continue
    return None


def read_plugin_meta(plugin_dir: Path) -> tuple[str, bool]:
    """Read (display_name, disabled) from plugin_dir/plugin.json, falling back to directory name."""
    name = plugin_dir.name
    disabled = False
    pj_path = plugin_dir / "plugin.json"
    if pj_path.is_file():
        pj = json.loads(pj_path.read_text(encoding="utf-8", errors="replace"))
        if isinstance(pj, dict):
            raw_name = str(pj.get("name") or "").strip()
            if raw_name:
                name = raw_name
            disabled = bool(pj.get("disabled", False))
    return name, disabled


def scaled_timeout(base_sec: int, repo_root: Path) -> int:
    """Timeout for external analyzers that grows with repo size: base x clamp(files / 400, 1, 6)."""
    files = _repo_file_count(str(repo_root))
    return int(base_sec * min(TIMEOUT_MAX_FACTOR, max(1.0, files / TIMEOUT_FILES_PER_STEP)))


@functools.lru_cache(maxsize=8)
def _repo_file_count(repo_root: str) -> int:
    return len(list_repo_files(Path(repo_root)))


STATIC_BUDGETS: dict[str, int] = {
    "AGENTS.md": 8192,
    "docs/DECISIONS.md": 8192,
    "docs/PLAN.md": 16384,
}

CODE_EXTS = (
    ".php", ".phtml", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".go", ".rb",
    ".rs", ".java", ".kt", ".kts", ".cs", ".swift", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp",
    ".dart", ".ex", ".exs", ".scala", ".zig", ".lua", ".vue", ".svelte", ".astro", ".css", ".scss",
)
SCAN_EXTS = CODE_EXTS + (".html", ".sql", ".sh")

BASE_SKIP_DIRS = {
    "vendor", "node_modules", "docs", "dist", "build", ".git", ".hg", ".svn", "venv", ".venv",
    "target", "coverage", "playwright-report", "test-results", "__pycache__", "out",
    "Pods", "DerivedData", "_build", "zig-out",
}
SKIP_CODE_DIRS = BASE_SKIP_DIRS | {"tests", "test", "__tests__"}
WALK_SKIP_DIRS = BASE_SKIP_DIRS

FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
QUOTED_STR_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
KNIP_CONFIG_NAMES = (
    "knip.json", "knip.jsonc", "knip.ts", "knip.js",
    "knip.config.ts", "knip.config.js", "knip.config.mjs",
)
STAGE_HEADING_RE = re.compile(r"^##\s+((?:Stage|Wave|Move)[-\s]?\d+)\b(.*)$", re.IGNORECASE)
CHECK_RE = re.compile(r"`?\[([ xX])\]`?")


def strip_jsonc(text: str) -> str:
    """Remove `//` and `/* */` comments outside double-quoted strings plus trailing commas before `}`/`]`."""
    out: list[str] = []
    n, i = len(text), 0
    in_str = False
    last_comma: int | None = None
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == "/" and text.startswith("//", i):
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if c == "/" and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
            continue
        if c == '"':
            in_str, last_comma = True, None
        elif c == ",":
            last_comma = len(out)
        elif c in "}]":
            if last_comma is not None:
                out[last_comma] = ""
            last_comma = None
        elif not c.isspace():
            last_comma = None
        out.append(c)
        i += 1
    return "".join(out)


def atomic_write_text(path: Path, text: str) -> None:
    """Write UTF-8 text atomically via sibling temp file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def safe_read_text(path: Path, max_bytes: int = MAX_FILE_READ_BYTES) -> tuple[str | None, str | None]:
    """Read UTF-8 text safely with a size cap, returning (content, error_message)."""
    try:
        st = path.stat()
    except OSError as exc:
        return None, f"cannot stat {path}: {exc}"
    if st.st_size > max_bytes:
        return None, f"{path.name} exceeds {max_bytes} byte read cap ({st.st_size} bytes)"
    try:
        return path.read_text(encoding="utf-8", errors="replace"), None
    except OSError as exc:
        return None, f"cannot read {path}: {exc}"


def resolve_repo_root(raw_path: Path) -> Path:
    """Resolve repository root consistently across all scripts (git or non-git)."""
    target = raw_path if raw_path.is_dir() else raw_path.parent
    if not target.is_dir():
        return target
    resolved = target.resolve()
    try:
        proc = subprocess.run(
            ["git", "-C", str(resolved), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return resolved

    if proc.returncode == 0 and proc.stdout.strip():
        git_root = Path(proc.stdout.strip()).resolve()
        has_target = any((resolved / m).exists() for m in ("AGENTS.md", "docs", "spec.html"))
        has_git = any((git_root / m).exists() for m in ("AGENTS.md", "docs", "spec.html"))
        if has_git or not has_target:
            return git_root
    return resolved


def is_prod_code_path(rel_path: str) -> bool:
    """Return True if rel_path is first-party production code subject to hygiene and crosscut scans."""
    rel = rel_path.replace("\\", "/").lstrip("./")
    if not any(rel.endswith(ext) for ext in CODE_EXTS):
        return False
    if rel.endswith(".min.js") or rel.endswith(".min.css"):
        return False
    parts = rel.split("/")
    return not any(p in SKIP_CODE_DIRS or p.startswith(".") for p in parts[:-1])


def list_prod_files(repo_root: Path, prefix: str = "", is_git: bool | None = None) -> list[tuple[str, Path]]:
    """First-party production files (.gitignore-aware via `list_repo_files`), optionally under a path prefix."""
    norm_prefix = prefix.strip().replace("\\", "/").lstrip("./")
    return [
        (rel, repo_root / rel)
        for rel in list_repo_files(repo_root, skip_dirs=SKIP_CODE_DIRS, is_git=is_git)
        if is_prod_code_path(rel) and (not norm_prefix or rel.startswith(norm_prefix))
    ]


LOCKFILE_NAMES = {
    "package-lock.json", "composer.lock", "pnpm-lock.yaml", "yarn.lock",
    "go.sum", "Package.resolved", "bun.lockb", "gradle.lockfile", "packages.lock.json",
}
ARTIFACT_PATTERNS = ("*.lock", "*.min.js", "*.min.css", "*.map", "*.pyc", "*.sqlite*")


def _keep_repo_path(rel: str, skip_dirs: set[str]) -> bool:
    parts = rel.split("/")
    if any(p in skip_dirs or p.startswith(".") for p in parts[:-1]):
        return False
    if any("/" in d and (rel.startswith(d + "/") or f"/{d}/" in rel) for d in skip_dirs):
        return False
    name = parts[-1]
    return name not in LOCKFILE_NAMES and not any(fnmatch.fnmatch(name, pat) for pat in ARTIFACT_PATTERNS)


def list_repo_files(repo_root: Path, skip_dirs: set[str] | None = None, is_git: bool | None = None, *, allow_subprocess: bool = True) -> list[str]:
    """Sorted POSIX relative file paths: git (.gitignore-aware) -> `rg --files` -> os.walk, always defense-in-depth filtered."""
    skips = set(BASE_SKIP_DIRS if skip_dirs is None else skip_dirs)
    raw: list[str] | None = None
    if allow_subprocess and is_git is not False:
        try:
            proc = subprocess.run(
                ["git", "-c", "core.quotePath=false", "-C", str(repo_root), "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                capture_output=True, timeout=15, check=False,
            )
            if proc.returncode == 0:
                raw = proc.stdout.decode("utf-8", errors="replace").split("\0")
        except (OSError, subprocess.TimeoutExpired):
            raw = None
    if allow_subprocess and raw is None and shutil.which("rg"):
        try:
            proc = subprocess.run(
                ["rg", "--files", "--sort", "path"], cwd=str(repo_root), capture_output=True, text=True, timeout=15, check=False
            )
            if proc.returncode in (0, 1):
                raw = proc.stdout.splitlines()
        except (OSError, subprocess.TimeoutExpired):
            raw = None
    if raw is None:
        raw = []
        for root, dirnames, filenames in os.walk(repo_root):
            dirnames[:] = sorted(d for d in dirnames if d not in skips and not d.startswith("."))
            raw.extend((Path(root) / f).relative_to(repo_root).as_posix() for f in filenames)
    out = {r.replace("\\", "/").removeprefix("./") for r in raw if r}
    return sorted(r for r in out if _keep_repo_path(r, skips) and (Path(repo_root) / r).is_file())


def has_files_with_ext(repo_root: Path, exts: tuple[str, ...], repo_files: list[str] | None = None, *, allow_subprocess: bool = True) -> bool:
    """True when the repo contains at least one real first-party file with one of `exts` (case-insensitive)."""
    files = repo_files if repo_files is not None else list_repo_files(repo_root, skip_dirs=SKIP_CODE_DIRS, allow_subprocess=allow_subprocess)
    lowered = tuple(e.lower() for e in exts)
    return any(f.lower().endswith(lowered) for f in files)


def resolve_ts_configs(repo_root: Path) -> list[Path]:
    """Real TS project configs; JSONC-safe solution `tsconfig.json` (`files: []` + `references`) expands to its references."""
    root_cfg = repo_root / "tsconfig.json"
    if not root_cfg.is_file():
        return []
    text, _ = safe_read_text(root_cfg)
    if text is None:
        return []
    try:
        data = json.loads(strip_jsonc(text.lstrip("\ufeff")))
    except ValueError:
        return [root_cfg]
    if not isinstance(data, dict):
        return []
    if data.get("files") == [] and isinstance(data.get("references"), list):
        resolved: list[Path] = []
        for ref in data["references"]:
            if isinstance(ref, dict) and isinstance(ref.get("path"), str):
                cand = (repo_root / ref["path"]).resolve()
                if cand.is_dir():
                    cand = cand / "tsconfig.json"
                if cand.is_file():
                    resolved.append(cand)
        return resolved
    return [root_cfg]


SANDBOX_WORKER_ERR_RE = re.compile(r"socket|parallel|operation not permitted|stream_socket_server", re.IGNORECASE)


def needs_phpstan_debug_retry(argv: list[str], output: str, name: str = "") -> bool:
    """True when a failed PHPStan run hit a sandbox worker/socket error and was not yet retried with `--debug`."""
    idx = 0
    while idx < len(argv) and ENV_ASSIGN_RE.match(argv[idx]):
        idx += 1
    is_phpstan = name == "phpstan" or (idx < len(argv) and Path(argv[idx]).name == "phpstan")
    return is_phpstan and "--debug" not in argv and bool(SANDBOX_WORKER_ERR_RE.search(output))


def strip_fenced_blocks(lines: list[str]) -> list[tuple[int, str]]:
    """Return (1-based lineno, line) pairs excluding CommonMark backtick/tilde fenced blocks."""
    out: list[tuple[int, str]] = []
    open_char: str | None = None
    open_len = 0
    for idx, line in enumerate(lines, start=1):
        m = FENCE_OPEN_RE.match(line)
        if open_char is None:
            if m:
                fence, info = m.group(1), m.group(2)
                if fence[0] == "`" and "`" in info:
                    out.append((idx, line))
                else:
                    open_char = fence[0]
                    open_len = len(fence)
            else:
                out.append((idx, line))
        else:
            if m and m.group(1)[0] == open_char and len(m.group(1)) >= open_len and not m.group(2).strip():
                open_char = None
                open_len = 0
    return out


def strip_inline_code(line: str, replacement: str = " ") -> str:
    """Replace CommonMark single- and multi-backtick code spans safely in O(L) time."""
    out: list[str] = []
    n = len(line)
    i = 0
    while i < n:
        if line[i] != "`":
            out.append(line[i])
            i += 1
            continue
        j = i
        while j < n and line[j] == "`":
            j += 1
        ticks = j - i
        k = j
        found = -1
        while k < n:
            if line[k] == "`":
                m = k
                while m < n and line[m] == "`":
                    m += 1
                if (m - k) == ticks:
                    found = m
                    break
                k = m
            else:
                k += 1
        if found != -1:
            out.append(replacement)
            i = found
        else:
            out.append(line[i:j])
            i = j
    return "".join(out)


def _ends_with_unescaped_pipe(s: str) -> bool:
    if not s.endswith("|"):
        return False
    bs = 0
    idx = len(s) - 2
    while idx >= 0 and s[idx] == "\\":
        bs += 1
        idx -= 1
    return (bs % 2) == 0


def split_md_row(line: str) -> list[str]:
    """Split a Markdown table row into cell texts, preserving multi-backtick spans and escaped pipes."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if _ends_with_unescaped_pipe(s):
        s = s[:-1]

    cells: list[str] = []
    buf: list[str] = []
    n = len(s)
    i = 0
    code_ticks = 0
    while i < n:
        ch = s[i]
        if code_ticks == 0 and ch == "\\" and i + 1 < n and s[i + 1] in ("|", "\\"):
            buf.append(s[i : i + 2])
            i += 2
            continue
        if ch == "`":
            j = i
            while j < n and s[j] == "`":
                j += 1
            run = j - i
            if code_ticks == 0:
                code_ticks = run
            elif run == code_ticks:
                code_ticks = 0
            buf.append(s[i:j])
            i = j
            continue
        if ch == "|" and code_ticks == 0:
            cells.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    cells.append("".join(buf).strip())
    return cells


def check_markdown_tables(rel_path: str, active_lines: list[tuple[int, str]]) -> list[str]:
    """Validate pipe/column counts for contiguous non-fenced Markdown tables."""
    errors: list[str] = []
    blocks: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []
    prev_lineno = -1

    def flush() -> None:
        nonlocal current
        if len(current) >= 2:
            blocks.append(current)
        current = []

    for lineno, raw in active_lines:
        if current and lineno != prev_lineno + 1:
            flush()
        stripped = raw.strip()
        if stripped.startswith("|"):
            if _ends_with_unescaped_pipe(stripped):
                current.append((lineno, stripped))
                prev_lineno = lineno
            elif current:
                errors.append(f"{rel_path}:{lineno} table row missing closing '|'")
                current.append((lineno, stripped))
                prev_lineno = lineno
            else:
                flush()
        else:
            flush()
    flush()

    for block in blocks:
        expected = len(split_md_row(block[0][1]))
        for lineno, row in block[1:]:
            got = len(split_md_row(row))
            if got != expected:
                errors.append(f"{rel_path}:{lineno} table pipe mismatch (expected {expected}, got {got})")
    return errors


FENCE_RE = re.compile(r"^\s*(?:```|~~~)")
TRACKER_REPO_RE = re.compile(r"(?i)^\s*(?:[-*]\s*)?(?:\*\*Tracker-Repo(?::\*\*|\*\*:)|Tracker-Repo:)\s*`?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`?")
TRACKER_DEPLOY_RE = re.compile(r"(?i)^\s*(?:[-*]\s*)?(?:\*\*Tracker-Deploy(?::\*\*|\*\*:)|Tracker-Deploy:)\s*`?([A-Za-z0-9_-]+)`?")
GITHUB_SSH_RE = re.compile(r"^(?:ssh://)?git@github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", re.I)
GITHUB_HTTPS_RE = re.compile(r"^https?://(?:[^@/]+@)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", re.I)
MCP_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s+)?(?:\*\*|`)?(?:Required-MCP|Project-MCP|MCP-Plugins|MCP)(?:\*\*|`)?\s*:\s*(?:\*\*)?\s*(.+)$"
    r"|^\s*(?:[-*]\s+)?\*\*(?:Required-MCP|Project-MCP|MCP-Plugins|MCP):\*\*\s*(.+)$",
    re.IGNORECASE,
)
IGNORED_MCP_TOKENS = {"none", "-", "n/a", "na"}
MCP_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")


def parse_github_remote(url: str) -> str:
    """Extract owner/repo from SSH or HTTPS GitHub remote URL."""
    raw = url.strip()
    for pat in (GITHUB_SSH_RE, GITHUB_HTTPS_RE):
        if (m := pat.match(raw)):
            return m.group(1)
    return ""


def parse_tracker_meta(lines: list[str]) -> tuple[str, str]:
    """Extract optional (tracker_repo, tracker_deploy) from Markdown lines outside fenced blocks."""
    slug, deploy = "", ""
    for _, raw in strip_fenced_blocks(lines):
        if not slug and (m := TRACKER_REPO_RE.match(raw)):
            slug = m.group(1)
        if not deploy and (m := TRACKER_DEPLOY_RE.match(raw)):
            deploy = m.group(1)
        if slug and deploy:
            break
    return slug, deploy


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []
    except OSError:
        return []


def _iter_declared_tokens(lines: list[str], pattern: re.Pattern[str], *, strip_parens: bool = False) -> list[str]:
    tokens: list[str] = []
    in_fence = False
    for line in lines:
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if in_fence or not (m := pattern.match(line)):
            continue
        raw_val = (m.group(1) or m.group(2) or "").strip()
        if strip_parens:
            raw_val = re.sub(r"\([^)]*\)", " ", raw_val)
        raw_val = re.sub(r"\s+\([^)]*\)\s*$", "", re.sub(r"\s+#.*$", "", raw_val))
        for part in re.split(r"[,;]+", raw_val):
            tokens.extend(part.strip().split())
    return tokens


def parse_declared_mcp_plugins_from_lines(lines: list[str]) -> list[str]:
    """Extract declared MCP plugin slugs from lines outside fenced code blocks."""
    found: list[str] = []
    seen: set[str] = set()
    for tok in _iter_declared_tokens(lines, MCP_LINE_RE, strip_parens=True):
        cleaned = tok.strip("`*'\"()[]{}").lower()
        if cleaned and cleaned not in IGNORED_MCP_TOKENS and MCP_SLUG_RE.match(cleaned) and cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)
    return found


def parse_declared_mcp_plugins(agents_md_path: Path) -> list[str]:
    """Extract declared MCP plugin slugs from AGENTS.md outside fenced code blocks."""
    return parse_declared_mcp_plugins_from_lines(_read_lines(agents_md_path))


PROJECT_CODE_RE = re.compile(r"^[A-Z][A-Z0-9]{1,7}$")
PROJECT_CODE_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*Project-Code(?::\*\*|\*\*:)|`Project-Code(?::`|`:)|Project-Code:)\s*(.*)$",
    re.IGNORECASE,
)


def parse_project_code(agents_path: Path) -> tuple[str, str | None]:
    """Parse optional Project-Code from AGENTS.md outside fenced blocks (single SSoT)."""
    if not agents_path.is_file():
        return "", None
    text, read_err = safe_read_text(agents_path)
    if text is None:
        return "", read_err
    for lineno, raw in strip_fenced_blocks(text.lstrip("\ufeff").splitlines()):
        m = PROJECT_CODE_LINE_RE.match(raw)
        if not m:
            continue
        val = m.group(1).strip()
        if len(val) >= 2 and val[0] == "`" and val[-1] == "`":
            val = val[1:-1]
        if PROJECT_CODE_RE.match(val):
            return val, None
        return "", f"{agents_path.name}:{lineno} invalid Project-Code {val!r} (expected ^[A-Z][A-Z0-9]{{1,7}}$)"
    return "", None
