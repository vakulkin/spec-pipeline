#!/usr/bin/env python3
"""Shared deterministic utilities, SSoT constants, atomic IO, and CommonMark parsers."""

from __future__ import annotations

import fnmatch
import functools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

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
    ".php", ".js", ".jsx", ".ts", ".tsx", ".py",
    ".go", ".rb", ".vue", ".svelte", ".css", ".scss",
)
SCAN_EXTS = CODE_EXTS + (".html", ".sql", ".sh")

BASE_SKIP_DIRS = {
    "vendor", "node_modules", "docs", "dist", "build",
    ".git", ".hg", ".svn", "venv", ".venv",
    "target", "coverage", "playwright-report", "test-results",
    "__pycache__", "out",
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


LOCKFILE_NAMES = {"package-lock.json", "composer.lock", "pnpm-lock.yaml", "yarn.lock"}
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


ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def format_error_tail(text: str, limit: int = 3000) -> str:
    """Strip ANSI codes; over `limit` keep the first 1200 and last 1600 chars so root-cause lines survive."""
    clean = ANSI_RE.sub("", text or "").strip()
    if len(clean) <= limit:
        return clean
    return clean[:1200] + "\n... (truncated) ...\n" + clean[-1600:]


def _split_safe_segments(cmd: str) -> tuple[list[str], str]:
    """Split on unquoted `&&`; return ([], error) when an unquoted shell metacharacter is present."""
    segs: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    i, n = 0, len(cmd)
    while i < n:
        c = cmd[i]
        if quote:
            cur.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                cur.append(cmd[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
        elif c == "\\" and i + 1 < n:
            cur.extend((c, cmd[i + 1]))
            i += 2
            continue
        elif c in "'\"":
            quote = c
            cur.append(c)
        elif cmd.startswith("&&", i):
            segs.append("".join(cur))
            cur = []
            i += 2
            continue
        elif c in "|;`<>\n&" or cmd.startswith("$(", i):
            return [], f"unsupported unquoted shell metacharacter {c!r} (allowed: quoting, `&&`, leading KEY=VAL)"
        else:
            cur.append(c)
        i += 1
    if quote:
        return [], "unterminated quote"
    segs.append("".join(cur))
    return segs, ""


def _to_text(val: Any) -> str:
    """Safely decode subprocess byte/str output fragments."""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val) if val else ""


def run_safe_command_detailed(
    cmd: str, cwd: Path, timeout: int, *, total_timeout: int | None = None
) -> tuple[int, str, str]:
    """Run `a && b` command lines with shell=False. Returns (exit code, output, failed_segment); -2 = rejected, -1 = timeout, 127 = not found."""
    segs, err = _split_safe_segments(cmd.strip())
    if err:
        return -2, err, ""
    total_cap = total_timeout if total_timeout is not None else min(timeout * max(1, len(segs)), max(timeout, 300))
    deadline = time.monotonic() + total_cap
    workdir = Path(cwd)
    out: list[str] = []
    for seg in segs:
        clean_seg = seg.strip()
        try:
            toks = shlex.split(seg)
        except ValueError as exc:
            return -2, f"cannot parse command: {exc}", clean_seg
        env = os.environ.copy()
        while toks and ENV_ASSIGN_RE.match(toks[0]):
            key, val = toks.pop(0).split("=", 1)
            env[key] = val
        if not toks:
            return -2, "empty command segment", clean_seg
        if toks[0] == "cd":
            if len(toks) != 2:
                return -2, "cd needs exactly one argument", clean_seg
            workdir = (workdir / toks[1]).resolve()
            if not workdir.is_dir():
                return 1, f"cd: no such directory: {toks[1]}", clean_seg
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return -1, f"Command {clean_seg!r} skipped: total chain timeout ({total_cap}s) exceeded", clean_seg
        seg_timeout = min(float(timeout), remaining)
        try:
            proc = subprocess.run(
                toks, shell=False, cwd=str(workdir), env=env,
                capture_output=True, text=True, timeout=seg_timeout, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            partial = (_to_text(exc.stdout) + "\n" + _to_text(exc.stderr)).strip()
            if partial:
                out.append(partial)
            out.append(f"Command {clean_seg!r} timed out after {round(seg_timeout, 1)}s")
            return -1, "\n".join(out), clean_seg
        except FileNotFoundError as exc:
            return 127, f"command not found: {toks[0]} ({exc})", clean_seg
        out.append((proc.stdout or "") + (proc.stderr or ""))
        if proc.returncode != 0:
            return proc.returncode, "\n".join(out), clean_seg
    return 0, "\n".join(out), ""


def run_safe_command(cmd: str, cwd: Path, timeout: int) -> tuple[int, str]:
    """Run `a && b` command lines with shell=False. Returns (exit code, output); -2 = rejected, 127 = not found."""
    code, out, _ = run_safe_command_detailed(cmd, cwd, timeout)
    return code, out


SHELL_SEPARATORS = {"&&", "||", ";", "|", "&", "\n"}
COMMAND_WRAPPERS = {"env", "command", "builtin", "nohup", "time", "sudo", "rtk"}
SP_TRIM_OPTS_WITH_ARG = {"--log-dir", "--max-lines", "--max-bytes"}
SHELL_NAMES = {"bash", "sh", "zsh", "dash", "ksh"}


def split_shell_segments(cmd: str) -> list[list[str]]:
    """Tokenize a shell command into pipeline/statement segments, handling line continuations and quotes."""
    normalized = re.sub(r"\\\r?\n", " ", cmd)
    try:
        lex = shlex.shlex(normalized, posix=True, punctuation_chars=";&|\n")
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        raw_parts = re.split(r"(&&|\|\||[;\n|&])", normalized)
        tokens = []
        for part in raw_parts:
            if part in SHELL_SEPARATORS:
                tokens.append(part)
            else:
                tokens.extend(t.strip("\"'") for t in part.split() if t.strip("\"'"))

    segments: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok in SHELL_SEPARATORS or set(tok) <= set(";&|\n"):
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


def shell_c_script(rest: list[str]) -> str | None:
    """Script text of `<shell> [-flags] -c <script>` (also combined flags such as `-lc`)."""
    for i, tok in enumerate(rest):
        if not tok.startswith("-") or tok == "--":
            return None
        if not tok.startswith("--") and "c" in tok[1:]:
            return rest[i + 1] if i + 1 < len(rest) else None
    return None


def strip_command_wrappers(seg: list[str]) -> int:
    idx = 0
    while idx < len(seg):
        word = seg[idx]
        base = Path(word).name.lower()
        if "=" in word and not word.startswith("-") and "/" not in word.split("=", 1)[0]:
            idx += 1
            continue
        if base in COMMAND_WRAPPERS:
            idx += 1
            while idx < len(seg) and seg[idx].startswith("-"):
                idx += 1
            continue
        trim_idx: int | None = idx if base == "sp-trim.py" else None
        if trim_idx is None and (base in ("python", "python3") or base.startswith("python3.")):
            j = idx + 1
            while j < len(seg) and seg[j].startswith("-"):
                if seg[j] == "-m" or seg[j] == "-c":
                    j = len(seg)
                    break
                j += 1
            if j < len(seg) and Path(seg[j]).name.lower() == "sp-trim.py":
                trim_idx = j
        if trim_idx is not None:
            k = trim_idx + 1
            if "--" in seg[k:]:
                idx = seg.index("--", k) + 1
                continue
            while k < len(seg) and seg[k].startswith("-"):
                opt = seg[k]
                k += 2 if opt in SP_TRIM_OPTS_WITH_ARG else 1
            idx = k
            continue
        break
    return idx


GIT_GLOBAL_OPTS_WITH_ARG = {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
GIT_GLOBAL_FLAGS = {
    "-p", "-P", "--paginate", "--no-pager", "--bare",
    "--no-replace-objects", "--literal-pathspecs", "--glob-pathspecs",
    "--noglob-pathspecs", "--icase-pathspecs", "--no-optional-locks",
}
NEGATION_PREFIX_RE = re.compile(
    r"(?:^|[\s,.;:(\[])(?:never|don'?t|do\s+not|avoid|without|no|not|не|нельзя|никогда|запрещено)"
    r"(?:\s+[^\s,.;:!?\n]+){0,3}\s+$",
    re.IGNORECASE,
)
WORKTREE_WIPE_PATHSPECS = {".", "./", ":/"}  # `git checkout [<ref>] .` discards every uncommitted edit under the pathspec
MAX_SHELL_DEPTH = 3


def detect_destructive_git(cmd: str, _depth: int = 0) -> str | None:
    """Return canonical destructive git label if cmd (or a `bash -c` sub-script) contains a destructive git invocation."""
    for seg in split_shell_segments(cmd):
        idx = strip_command_wrappers(seg)
        if idx < len(seg) and Path(seg[idx]).name.lower() in SHELL_NAMES:
            inner = shell_c_script(seg[idx + 1 :])
            if inner and _depth < MAX_SHELL_DEPTH and (label := detect_destructive_git(inner, _depth + 1)):
                return label
            continue
        if idx >= len(seg) or Path(seg[idx]).name.lower() != "git":
            continue
        idx += 1

        while idx < len(seg):
            tok = seg[idx]
            if tok in GIT_GLOBAL_OPTS_WITH_ARG:
                idx += 2
                continue
            if any(tok.startswith(opt + "=") for opt in GIT_GLOBAL_OPTS_WITH_ARG):
                idx += 1
                continue
            if tok in GIT_GLOBAL_FLAGS or (tok.startswith("-C") and len(tok) > 2):
                idx += 1
                continue
            break

        if idx >= len(seg):
            continue
        sub, rest = seg[idx].lower(), seg[idx + 1 :]

        if sub == "reset" and any(t == "--hard" for t in rest):
            return "git reset --hard"
        if sub == "clean":
            for t in rest:
                if t == "--force" or (t.startswith("-") and not t.startswith("--") and "f" in t[1:]):
                    return "git clean -f"
        if sub == "checkout":
            if "--" in rest or any(t in ("-f", "--force") for t in rest):
                return "git checkout --"
            if any(t in WORKTREE_WIPE_PATHSPECS for t in rest):
                return "git checkout ."
        if sub == "restore":
            staged_only = any(t in ("-S", "--staged") for t in rest) and not any(t in ("-W", "--worktree") for t in rest)
            if not staged_only:
                return "git restore"
        if sub == "branch" and any(t == "-D" for t in rest):
            return "git branch -D"
        if sub == "push":
            for t in rest:
                if t == "--force-with-lease" or t.startswith("--force-with-lease="):
                    continue
                if t in ("-f", "--force") or (not t.startswith("-") and t.startswith("+") and len(t) > 1):
                    return "git push --force"
    return None


def is_affirmative_opt_in(user_text: str, token: str) -> bool:
    """Return True if token appears in user_text without an immediate negation prefix."""
    pattern = re.compile(r"(?<![A-Za-z0-9_/-])" + re.escape(token) + r"(?![A-Za-z0-9_/-])", re.IGNORECASE)
    for m in pattern.finditer(user_text):
        prefix = user_text[max(0, m.start() - 32) : m.start()]
        if not NEGATION_PREFIX_RE.search(prefix):
            return True
    return False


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
