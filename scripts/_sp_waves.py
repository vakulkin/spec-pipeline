#!/usr/bin/env python3
"""Deterministic plan parsing, gate auto-detection, git checkpoints & prompt builders for sp-wave-runner."""

from __future__ import annotations

import hashlib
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
from typing import Any

from _sp_common import (
    CHECK_RE,
    KNIP_CONFIG_NAMES,
    STAGE_HEADING_RE,
    _keep_repo_path,
    _split_safe_segments,
    atomic_write_text,
    format_error_tail,
    has_files_with_ext,
    list_repo_files,
    needs_phpstan_debug_retry,
    resolve_ts_configs,
    run_safe_command,
    run_safe_command_detailed,
    safe_read_text,
    strip_fenced_blocks,
)
from _sp_context import PATH_RE, SKIP_PARTS, TEST_RE, build_context_pack
from _sp_repomap import build_repomap
from _sp_symbols import CTAGS_EXCLUDES, load_tags

_run_safe_command = run_safe_command
_format_error_tail = format_error_tail

LOCK_STALE_SEC = 45 * 60
STAGE_FILE_RE = PATH_RE
BUDGET_PREFIX = "BUDGET:"


def lock_path(repo_root: Path) -> Path:
    key = hashlib.sha1(str(repo_root.resolve()).encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / f"sp-wave-{key}.lock"


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def acquire_run_lock(repo_root: Path) -> tuple[bool, str]:
    """Exclusive per-repo runner lock; stale = dead pid or no heartbeat for LOCK_STALE_SEC. Returns (ok, detail).

    The pid alone cannot prove ownership (a workflow host may run several scripts in one process),
    so a live lock with a fresh heartbeat is always honoured, even for the current pid.
    """
    path = lock_path(repo_root)
    payload = json.dumps({"pid": os.getpid(), "ts": time.time(), "repo": str(repo_root)})
    for _ in range(2):
        try:
            fd = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            return True, str(path)
        except FileExistsError:
            try:
                info = json.loads(path.read_text(encoding="utf-8"))
                age = time.time() - float(info.get("ts", 0))
                pid = int(info.get("pid", 0))
            except (OSError, ValueError):
                info, age, pid = {}, LOCK_STALE_SEC + 1, 0
            if pid and _pid_alive(pid) and age < LOCK_STALE_SEC:
                return False, f"another wave runner is active (pid={pid}, heartbeat {int(age)}s ago)"
            try:
                path.unlink()
            except OSError:
                return False, "cannot replace stale lock"
    return False, "lock contention"


def heartbeat_run_lock(repo_root: Path) -> None:
    """Refresh the lock timestamp (call per stage / agent) so long runs are never considered stale."""
    try:
        path = lock_path(repo_root)
        info = json.loads(path.read_text(encoding="utf-8"))
        if int(info.get("pid", 0)) == os.getpid():
            info["ts"] = time.time()
            atomic_write_text(path, json.dumps(info))
    except (OSError, ValueError):
        pass


def release_run_lock(repo_root: Path) -> None:
    try:
        info = json.loads(lock_path(repo_root).read_text(encoding="utf-8"))
        if int(info.get("pid", 0)) == os.getpid():
            lock_path(repo_root).unlink()
    except (OSError, ValueError):
        pass


def count_stage_files(body: str) -> list[str]:
    """Distinct production files a stage touches; docs, manifests, tests and bookkeeping files are not counted."""
    block = _target_files_block(body)
    seen: list[str] = []
    for src in ([block] if block and STAGE_FILE_RE.search(block) else [body]):
        for m in STAGE_FILE_RE.finditer(src):
            p = m.group(1)
            if p in seen or _is_uncounted_path(p):
                continue
            seen.append(p)
    return seen


def _target_files_block(body: str) -> str:
    """`Target files...:` line plus following lines until a blank line, heading, or the next sibling/labeled field."""
    lines = body.splitlines()
    for i, ln in enumerate(lines):
        m = TARGET_FILES_RE.match(ln)
        if not m:
            continue
        base_indent = len(ln) - len(ln.lstrip(" "))
        is_bullet_header = bool(BULLET_RE.match(ln))
        out = [m.group(1)]
        for nxt in lines[i + 1 :]:
            if not nxt.strip() or nxt.lstrip().startswith("#"):
                break
            indent = len(nxt) - len(nxt.lstrip(" "))
            if is_bullet_header and indent <= base_indent:
                break
            if not is_bullet_header and not BULLET_RE.match(nxt) and indent <= base_indent and LABEL_RE.match(nxt):
                break
            out.append(nxt)
        return "\n".join(out)
    return ""


def _is_uncounted_path(p: str) -> bool:
    if p in ("AGENTS.md", "PLAN.md", "spec.html") or p.startswith("docs/"):
        return True
    if "/" not in p and (p in ROOT_MANIFESTS or (p.startswith("tsconfig") and p.endswith(".json"))):
        return True
    return bool(TEST_RE.search(p))

TARGET_FILES_RE = re.compile(r"(?i)^\s*(?:[-*]\s*)?\**Target files.*?:\**\s*(.*)$")
BULLET_RE = re.compile(r"^\s*[-*+]\s")
LABEL_RE = re.compile(r"^\s*(?:[-*+]\s*)?\**[A-Za-z][A-Za-z &/()-]{0,60}\**\s*:")
ROOT_MANIFESTS = {"package.json", "composer.json", "pyproject.toml"}
REPOMAP_MIN_FILES = 4

PROTECTED_BRANCHES = {"main", "master", "HEAD", ""}
E2E_SKIP_RE = re.compile(r"(?:\b(?:playwright|cypress|wdio|e2e)\b|test:e2e|:e2e\b)", re.IGNORECASE)
E2E_STAGE_RE = re.compile(r"(?:\[E2E\]|tests/e2e/|test:e2e|\b(?:playwright|cypress|wdio)\b)", re.IGNORECASE)
GATE_FAST_RE = re.compile(r"(?im)^\s*(?:[-*]\s*)?(?:\*\*|`)?Gate-Fast(?:\*\*|`)?\s*:?\s*(?:\*\*)?\s*(.+)$")


def is_e2e_stage(stage: dict[str, Any]) -> bool:
    """True when a stage heading or body explicitly targets browser E2E suites or E2E gates."""
    return bool(E2E_STAGE_RE.search(f"{stage.get('rawHeading', '')}\n{stage.get('body', '')}"))
GATE_FULL_RE = re.compile(r"(?im)^\s*(?:[-*]\s*)?(?:\*\*|`)?Gate-Full(?:\*\*|`)?\s*:?\s*(?:\*\*)?\s*(.+)$")
AUTOPILOT_COMMIT_OFF_RE = re.compile(r"(?im)^\s*(?:[-*]\s*)?(?:\*\*|`)?Autopilot-Commit(?:\*\*|`)?\s*:?\s*(?:\*\*)?\s*`?(?:off|false|no|manual)`?\b")
BACKTICK_CMD_RE = re.compile(r"`([^`]+)`")
PARALLEL_SAFE_RE = re.compile(r"(?im)^\s*(?:[-*]\s*)?(?:\*\*|`)?Parallel(?:\*\*|`)?\s*:\s*(?:\*\*|`)?safe(?:\*\*|`)?(?=\s|$|[),.;])")


def _norm_stage_id(raw_id: str) -> str:
    collapsed = re.sub(r"\s+", "-", raw_id.strip())
    parts = collapsed.split("-", 1)
    if len(parts) == 2:
        return f"{parts[0].capitalize()}-{parts[1]}"
    return collapsed.capitalize()


def parse_plan_stages(plan_path: Path, only_stages: list[str] | None = None) -> list[dict[str, Any]]:
    """Parse unchecked ## Stage-N / Wave-N / Move-N sections from PLAN.md in order."""
    text, _ = safe_read_text(plan_path)
    if text is None:
        return []
    lines = text.splitlines()
    active = strip_fenced_blocks(lines)

    headings: list[tuple[int, str, str, bool]] = []
    for lineno, line in active:
        hm = STAGE_HEADING_RE.match(line)
        if not hm:
            continue
        cm = CHECK_RE.search(line)
        if not cm:
            continue
        stage_id = _norm_stage_id(hm.group(1))
        checked = cm.group(1).lower() == "x"
        headings.append((lineno, stage_id, line.strip(), checked))

    want_set: set[str] | None = None
    if only_stages:
        want_set = {_norm_stage_id(s).lower() for s in only_stages if str(s).strip()}

    stages: list[dict[str, Any]] = []
    for idx, (lineno, stage_id, raw_heading, checked) in enumerate(headings):
        if checked:
            continue
        if want_set is not None and stage_id.lower() not in want_set:
            continue
        next_lineno = headings[idx + 1][0] - 1 if idx + 1 < len(headings) else len(lines)
        full_body = "\n".join(lines[lineno:next_lineno]).strip()
        active_body = "\n".join(ln for _, ln in strip_fenced_blocks(full_body.splitlines()))
        tgt_block = _target_files_block(active_body)
        body_slice = full_body[:3500] + ("\n... [TRUNCATED: stage body > 3500 chars]" if len(full_body) > 3500 else "")
        stages.append({
            "id": stage_id,
            "line": lineno,
            "rawHeading": raw_heading,
            "checked": checked,
            "body": body_slice,
            "parallelSafe": bool(PARALLEL_SAFE_RE.search(f"{raw_heading}\n{active_body}")),
            "targetFiles": list(dict.fromkeys(_norm_rel(m.group(1)) for m in STAGE_FILE_RE.finditer(tgt_block))),
        })
    return stages


def verify_stage_marked_done(plan_path: Path, stage_id: str) -> bool:
    """Return True if stage_id heading in plan_path is marked [x]/[X]."""
    text, _ = safe_read_text(plan_path)
    if text is None:
        return False
    target = _norm_stage_id(stage_id).lower()
    for _, line in strip_fenced_blocks(text.splitlines()):
        hm = STAGE_HEADING_RE.match(line)
        if not hm:
            continue
        if _norm_stage_id(hm.group(1)).lower() == target:
            cm = CHECK_RE.search(line)
            return bool(cm and cm.group(1).lower() == "x")
    return False


def mark_stage_done(plan_path: Path, stage_id: str) -> bool:
    """Deterministically mark stage_id heading as [x] outside fenced code blocks."""
    text, _ = safe_read_text(plan_path)
    if text is None:
        return False
    lines = text.splitlines()
    active_idx = {lineno - 1 for lineno, _ in strip_fenced_blocks(lines)}
    target = _norm_stage_id(stage_id).lower()
    for idx, line in enumerate(lines):
        if idx not in active_idx:
            continue
        hm = STAGE_HEADING_RE.match(line)
        if not hm or _norm_stage_id(hm.group(1)).lower() != target:
            continue
        cm = CHECK_RE.search(line)
        if not cm:
            return False
        if cm.group(1).lower() == "x":
            return True
        lines[idx] = line[: cm.start(1)] + "x" + line[cm.end(1) :]
        out = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
        atomic_write_text(plan_path, out)
        return True
    return False


GIT_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


def git_head_sha(repo_root: Path) -> str:
    """Current HEAD SHA, or "" for a non-git directory or a repository without commits."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", "HEAD"],
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _git_lines(repo_root: Path, *argv: str) -> list[str]:
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotePath=false", "-C", str(repo_root), *argv],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    return proc.stdout.splitlines() if proc.returncode == 0 else []


def collect_changed_files(
    repo_root: Path,
    reported: list[str] | None = None,
    limit: int = 60,
    base_sha: str = "",
) -> list[str]:
    """Deduplicated changed paths: reported + `git diff --name-only <base_sha|HEAD>` + untracked (commits since base_sha included)."""
    root_prefix = str(repo_root.resolve()).replace("\\", "/").rstrip("/") + "/"
    raw_items: list[str] = list(reported or [])

    if inspect_git_state(repo_root)["isGit"]:
        base = base_sha or git_head_sha(repo_root)
        raw_items.extend(_git_lines(repo_root, "diff", "--name-only", *([base] if base else [])))
        raw_items.extend(_git_lines(repo_root, "ls-files", "--others", "--exclude-standard"))

    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        norm = str(item).strip().replace("\\", "/")
        if norm.startswith(root_prefix):
            norm = norm[len(root_prefix) :]
        while norm.startswith("./"):
            norm = norm[2:]
        if not norm or norm == "docs/PLAN.md":
            continue
        if norm.startswith("node_modules/") or "/node_modules/" in norm:
            continue
        if not (repo_root / norm).is_file():
            continue
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
            if len(out) >= max(1, limit):
                break
    return out


def count_changed_lines(repo_root: Path, base_sha: str, paths: list[str]) -> int:
    """Added+deleted lines vs base_sha (`git diff --numstat`); untracked and non-git files count their full line total."""
    numstat: dict[str, int] = {}
    untracked: set[str] = set()
    if paths and inspect_git_state(repo_root)["isGit"]:
        if base_sha:
            for ln in _git_lines(repo_root, "diff", "--numstat", "--no-renames", base_sha, "--", *paths):
                added, deleted, name = (ln.split("\t", 2) + ["", "", ""])[:3]
                numstat[name] = (int(added) if added.isdigit() else 0) + (int(deleted) if deleted.isdigit() else 0)
        untracked = set(_git_lines(repo_root, "ls-files", "--others", "--exclude-standard"))
        is_git = True
    else:
        is_git = False
    total = 0
    for p in paths:
        if p in numstat:
            total += numstat[p]
        elif p in untracked or not is_git:
            try:
                with (repo_root / p).open("rb") as fh:
                    total += sum(1 for _ in fh)
            except OSError:
                continue
    return total


def _filter_e2e(cmds: list[str]) -> tuple[list[str], list[str]]:
    keep: list[str] = []
    skipped: list[str] = []
    for cmd in cmds:
        c = cmd.strip()
        if not c:
            continue
        segs, seg_err = _split_safe_segments(c)
        if seg_err:
            (skipped if E2E_SKIP_RE.search(c) else keep).append(c)
            continue
        non_empty = [s.strip() for s in segs if s.strip()]
        kept_segs: list[str] = []
        for seg in non_empty:
            if E2E_SKIP_RE.search(seg):
                if seg not in skipped:
                    skipped.append(seg)
            elif "sp-verify.py" in seg and len(non_empty) > 1:
                continue
            else:
                kept_segs.append(seg)
        if kept_segs:
            keep.append(" && ".join(kept_segs))
    return keep, skipped


def detect_gate_commands(repo_root: Path, *, allow_subprocess: bool = True) -> dict[str, Any]:
    """Detect deterministic sandbox-safe gate commands from AGENTS.md or repo manifests."""
    fast: list[str] = []
    full: list[str] = []
    skipped_e2e: list[str] = []
    source = "none"

    agents_path = repo_root / "AGENTS.md"
    if agents_path.is_file():
        agents_text, _ = safe_read_text(agents_path)
        if agents_text:
            for _, line in strip_fenced_blocks(agents_text.splitlines()):
                if (m_fast := GATE_FAST_RE.match(line)):
                    fast.extend(BACKTICK_CMD_RE.findall(m_fast.group(1)))
                if (m_full := GATE_FULL_RE.match(line)):
                    full.extend(BACKTICK_CMD_RE.findall(m_full.group(1)))
            if full:
                full, skipped_e2e = _filter_e2e(full)
                fast, _ = _filter_e2e(fast)
                return {"source": "agents", "fast": fast, "full": full, "skippedE2e": skipped_e2e}

    pkg_path = repo_root / "package.json"
    if pkg_path.is_file():
        pkg_text, _ = safe_read_text(pkg_path)
        pkg: dict[str, Any] = {}
        if pkg_text:
            try:
                loaded = json.loads(pkg_text)
                if isinstance(loaded, dict):
                    pkg = loaded
            except ValueError:
                pkg = {}
        scripts = pkg.get("scripts") if isinstance(pkg.get("scripts"), dict) else {}
        deps: dict[str, Any] = {}
        for k in ("dependencies", "devDependencies"):
            if isinstance(pkg.get(k), dict):
                deps.update(pkg[k])

        if "typecheck" in scripts:
            full.append("npm run typecheck")
        elif "check" in scripts:
            full.append("npm run check")
        elif (repo_root / "tsconfig.json").is_file():
            use_vue = "vue-tsc" in deps or any("vue-tsc" in str(v) for v in scripts.values())
            bin_name = "vue-tsc" if use_vue else "tsc"
            repo_res = repo_root.resolve()
            for cfg in resolve_ts_configs(repo_res):
                rel_cfg = cfg.relative_to(repo_res).as_posix()
                if rel_cfg == "tsconfig.json":
                    full.append(f"npx --no-install {bin_name} --noEmit")
                else:
                    full.append(f"npx --no-install {bin_name} -p {rel_cfg} --noEmit")

        if "lint" in scripts:
            full.append("npm run lint")

        if "knip" in scripts:
            full.append("npm run knip")
        elif any((repo_root / k).is_file() for k in KNIP_CONFIG_NAMES):
            full.append("npx --no-install knip")

        if "test" in scripts:
            raw_test = str(scripts["test"])
            if "no test specified" not in raw_test.lower():
                if E2E_SKIP_RE.search(raw_test):
                    skipped_e2e.append("npm run test")
                else:
                    full.append("npm run test")
                    if not fast:
                        fast.append("npm run test")

        if "build" in scripts:
            raw_build = str(scripts["build"])
            if not E2E_SKIP_RE.search(raw_build):
                full.append("npm run build")

        for k, v in scripts.items():
            if k not in ("test", "build") and ("e2e" in k.lower() or E2E_SKIP_RE.search(str(v))):
                cand = f"npm run {k}"
                if cand not in skipped_e2e:
                    skipped_e2e.append(cand)
        if full or skipped_e2e:
            source = "auto"

    composer_path = repo_root / "composer.json"
    if composer_path.is_file():
        ctext, _ = safe_read_text(composer_path)
        cscripts: dict[str, Any] = {}
        try:
            cjson = json.loads(ctext or "{}")
            if isinstance(cjson, dict) and isinstance(cjson.get("scripts"), dict):
                cscripts = cjson["scripts"]
        except ValueError:
            cscripts = {}
        has_composer = bool(shutil.which("composer"))
        if has_composer:
            for name in ("typecheck", "analyse", "analyze", "phpstan", "psalm", "stan", "lint", "cs", "cs-check"):
                if name in cscripts:
                    full.append(f"composer run {name} --no-interaction")
        if not any(c.startswith("composer run") for c in full):
            for tool, cmd in (("phpstan", "vendor/bin/phpstan analyse --no-progress"), ("psalm", "vendor/bin/psalm --no-progress")):
                if (repo_root / "vendor" / "bin" / tool).is_file():
                    full.append(cmd)
                    break
        if "test" in cscripts and has_composer:
            full.append("composer run test --no-interaction")
            fast.append("composer run test --no-interaction")
        elif (repo_root / "vendor" / "bin" / "phpunit").is_file():
            full.append("vendor/bin/phpunit")
            fast.append("vendor/bin/phpunit")
        if full:
            source = "auto"

    if ((repo_root / "pyproject.toml").is_file() or (repo_root / "tests").is_dir()) and has_files_with_ext(repo_root, (".py",), allow_subprocess=allow_subprocess):
        if shutil.which("ruff"):
            full.append("ruff check .")
        if (repo_root / "mypy.ini").is_file() and shutil.which("mypy"):
            full.append("mypy .")
        tests_dir = repo_root / "tests"
        if tests_dir.is_dir() and any(tests_dir.glob("test_*.py")):
            if shutil.which("pytest") and ((repo_root / "pyproject.toml").is_file() or (repo_root / "pytest.ini").is_file()):
                full.append("pytest -q")
            else:
                full.append('python3 -B -m unittest discover -s tests -p "test_*.py"')
        if full:
            source = "auto"

    if (repo_root / "go.mod").is_file() and shutil.which("go"):
        full.extend(["go vet ./...", "go test ./..."])
        source = "auto"

    fast, _ = _filter_e2e(fast)
    full, more_e2e = _filter_e2e(full)
    for item in more_e2e:
        if item not in skipped_e2e:
            skipped_e2e.append(item)
    return {"source": source, "fast": fast, "full": full, "skippedE2e": skipped_e2e}


def run_deterministic_gate(
    repo_root: Path,
    plugin_root: Path,
    gate_cmds: list[str],
    timeout_sec: int = 120,
) -> dict[str, Any]:
    """Execute sp-verify.py + deterministic gate commands, stopping cleanly on first failure."""
    results: list[dict[str, Any]] = []
    verify_py = plugin_root / "scripts" / "sp-verify.py"

    if verify_py.is_file():
        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [sys.executable, "-B", str(verify_py), str(repo_root)],
                capture_output=True, text=True, timeout=min(30, timeout_sec), check=False,
            )
            results.append({"cmd": "sp-verify.py", "exitCode": proc.returncode, "passed": proc.returncode == 0, "elapsedSec": round(time.monotonic() - t0, 3)})
            if proc.returncode != 0:
                tail = _format_error_tail((proc.stdout or "") + "\n" + (proc.stderr or ""))
                return {"passed": False, "failedCmd": "sp-verify.py", "failedSegment": "sp-verify.py", "results": results, "errorTail": tail}
        except (OSError, subprocess.TimeoutExpired) as exc:
            results.append({"cmd": "sp-verify.py", "exitCode": -1, "passed": False, "elapsedSec": round(time.monotonic() - t0, 3)})
            return {"passed": False, "failedCmd": "sp-verify.py", "failedSegment": "sp-verify.py", "results": results, "errorTail": _format_error_tail(str(exc))}

    for cmd in gate_cmds:
        if E2E_SKIP_RE.search(cmd):
            continue
        t0 = time.monotonic()
        try:
            code, output, failed_seg = run_safe_command_detailed(cmd, repo_root, timeout_sec)
            segs, seg_err = _split_safe_segments(cmd)
            if code > 0 and not seg_err and any(needs_phpstan_debug_retry(shlex.split(s), output) for s in segs if s.strip()):
                code, output, failed_seg = run_safe_command_detailed(f"{cmd} --debug", repo_root, timeout_sec)
            results.append({"cmd": cmd, "exitCode": code, "passed": code == 0, "elapsedSec": round(time.monotonic() - t0, 3)})
            if code != 0:
                return {"passed": False, "failedCmd": cmd, "failedSegment": failed_seg or cmd, "results": results, "errorTail": _format_error_tail(output)}
        except (OSError, subprocess.TimeoutExpired) as exc:
            results.append({"cmd": cmd, "exitCode": -1, "passed": False, "elapsedSec": round(time.monotonic() - t0, 3)})
            return {"passed": False, "failedCmd": cmd, "failedSegment": cmd, "results": results, "errorTail": _format_error_tail(str(exc))}

    return {"passed": True, "failedCmd": None, "failedSegment": "", "results": results, "errorTail": ""}


def _norm_rel(path: str) -> str:
    """POSIX relative path without surrounding quotes or leading `./`."""
    norm = path.strip().strip('"').replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def inspect_git_state(repo_root: Path) -> dict[str, Any]:
    """Inspect git branch and working tree cleanliness (incl. `dirtyPaths`) without modifying state."""
    try:
        inside = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            return {"isGit": False, "branch": "", "dirtyCount": 0, "dirtyPaths": [], "isProtected": True}
        br = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        branch = br.stdout.strip() if br.returncode == 0 else ""
        st = subprocess.run(
            ["git", "-c", "core.quotePath=false", "-C", str(repo_root), "status", "--porcelain", "-uall"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        lines = [ln for ln in st.stdout.splitlines() if ln.strip()] if st.returncode == 0 else []
        paths = [_norm_rel(ln[3:].split(" -> ")[-1]) for ln in lines]
        return {"isGit": True, "branch": branch, "dirtyCount": len(lines), "dirtyPaths": paths, "isProtected": branch in PROTECTED_BRANCHES}
    except (OSError, subprocess.TimeoutExpired):
        return {"isGit": False, "branch": "", "dirtyCount": 0, "dirtyPaths": [], "isProtected": True}


def unrelated_dirty_paths(git_info: dict[str, Any], plan_rel: str) -> list[str]:
    """Pre-existing dirty paths other than the plan file (which /sp-plan and /sp-sync legitimately write)."""
    plan = _norm_rel(plan_rel)
    return [p for p in git_info.get("dirtyPaths", []) if p != plan]


def is_autopilot_commit_disabled(repo_root: Path) -> bool:
    """Return True when AGENTS.md declares Autopilot-Commit: off/false/no/manual."""
    agents_path = repo_root / "AGENTS.md"
    if not agents_path.is_file():
        return False
    text, _ = safe_read_text(agents_path)
    if not text:
        return False
    return any(AUTOPILOT_COMMIT_OFF_RE.match(line) for _, line in strip_fenced_blocks(text.splitlines()))


def maybe_wip_commit(
    repo_root: Path,
    stage_id: str,
    summary: str,
    auto_commit_mode: str = "auto",
) -> dict[str, Any]:
    """Create a local checkpoint commit ONLY on non-main/master branches (never runs git push)."""
    if auto_commit_mode == "off":
        return {"status": "skipped", "reason": "auto_commit=off"}
    if is_autopilot_commit_disabled(repo_root):
        return {"status": "skipped", "reason": "Autopilot-Commit: off in AGENTS.md"}
    git_info = inspect_git_state(repo_root)
    if not git_info["isGit"]:
        return {"status": "skipped", "reason": "not a git repo"}
    branch = git_info["branch"]
    if git_info["isProtected"]:
        return {"status": "skipped", "reason": f"protected branch '{branch}' (no auto-commit on main/master)"}
    if git_info["dirtyCount"] == 0:
        return {"status": "skipped", "reason": "no changes to commit"}

    clean_summary = " ".join(summary.splitlines()).strip()[:72] or "complete wave"
    msg = f"wip({stage_id}): {clean_summary}"
    try:
        add_p = subprocess.run(["git", "-C", str(repo_root), "add", "-A", "--", ".", ":!.env", ":!.env.*", ":!*.tmp"], capture_output=True, text=True, timeout=10, check=False)
        if add_p.returncode != 0:
            return {"status": "error", "reason": (add_p.stderr or add_p.stdout).strip()[:300]}
        ci_p = subprocess.run(["git", "-C", str(repo_root), "commit", "-m", msg], capture_output=True, text=True, timeout=15, check=False)
        if ci_p.returncode != 0:
            return {"status": "error", "reason": (ci_p.stderr or ci_p.stdout).strip()[:300]}
        sha_p = subprocess.run(["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5, check=False)
        return {"status": "committed", "branch": branch, "sha": sha_p.stdout.strip()}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"status": "error", "reason": str(exc)[:300]}


def run_final_prescan(
    repo_root: Path, plugin_root: Path, changed_files: list[str] | None = None, base_sha: str = ""
) -> str:
    """Deterministic pre-scan digest for the final read-only /sp-sync pass (crosscut scoped to changed files)."""
    prep = str(plugin_root / "scripts" / "sp-audit-prep.py")
    crosscut = [sys.executable, "-B", prep, "crosscut", str(repo_root), "--lens", "all"]
    if changed_files:
        crosscut += ["--files", ",".join(changed_files)]
    diff = (
        ["git", "-C", str(repo_root), "diff", "--stat", base_sha]
        if base_sha
        else ["git", "-C", str(repo_root), "status", "--short"]
    )
    cmds = [
        ("sp-verify", [sys.executable, "-B", str(plugin_root / "scripts" / "sp-verify.py"), str(repo_root), "--strict-budgets"], 900),
        ("crosscut", crosscut, 3200),
        ("git-diff", diff, 1200),
    ]
    sections: list[str] = []
    for label, argv, cap in cmds:
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=45, check=False)
            out = (proc.stdout or proc.stderr or "").strip()
            if label == "git-diff" and proc.returncode != 0:
                continue
            sections.append(f"=== {label} (exit={proc.returncode}) ===\n{out[:cap]}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            sections.append(f"=== {label} (error) ===\n{exc}")
    return "\n\n".join(sections)[:6000]


def build_stage_prompt(
    stage: dict[str, Any],
    repo_root: Path,
    plan_rel: str,
    fast_cmds: list[str],
    full_cmds: list[str],
    plugin_root: Path | None = None,
) -> str:
    fast_note = "; ".join(fast_cmds) if fast_cmds else "targeted unit tests for modified files"
    full_note = "; ".join(full_cmds) if full_cmds else "external gate"
    repo_files = list_repo_files(repo_root, skip_dirs=SKIP_PARTS)
    tag_files = [f for f in repo_files if _keep_repo_path(f, set(CTAGS_EXCLUDES))]
    tags = load_tags(repo_root, files=tag_files)
    pack = build_context_pack(repo_root, stage["body"], tags=tags, repo_files=repo_files)
    pack_lines = "\n".join(ln for ln in pack.splitlines() if not ln.startswith("## Context Pack"))
    needs_map = (
        not pack
        or "0 hits" in pack_lines
        or "unconfirmed" in pack_lines
        or len(count_stage_files(stage["body"])) >= REPOMAP_MIN_FILES
    )
    repomap = ""
    if needs_map:
        focus = list(dict.fromkeys(m.group(1) for m in PATH_RE.finditer(stage["body"] + "\n" + pack)))
        repomap = build_repomap(repo_root, focus, budget=1500, tags=tags, repo_files=repo_files)
    pack_block = "".join(f"\n\n{b}" for b in (pack, repomap) if b)
    return (
        f"Execute ONLY `{stage['id']}` in `{repo_root}`.\n"
        f"Fast tests + 1x fast static/lint/dead-code pre-check before finish: {fast_note}. Forbidden here (runner runs them after `finish`): full `Gate-Full` ({full_note}), `sp-verify.py`, E2E.\n"
        f"In `finish`, fill `briefing` (`what`, `why`, `approach`, `nuances`) in plain language for the user walkthrough.\n\n"
        f"## Stage Spec ({stage['rawHeading']})\n{stage['body']}{pack_block}"
    )


def build_continue_prompt(
    stage: dict[str, Any],
    repo_root: Path,
    plan_rel: str,
    remaining: str,
    fast_cmds: list[str],
    plugin_root: Path | None = None,
) -> str:
    fast_note = "; ".join(fast_cmds) if fast_cmds else "targeted unit tests for modified files"
    pack = build_context_pack(repo_root, remaining + "\n" + stage["body"], budget=2000)
    pack_block = f"\n\n{pack}" if pack else ""
    return (
        f"Continue `{stage['id']}` in `{repo_root}` (`Gate: OPEN`, <=15 model turns). A previous worker ran out of budget; its edits are on disk.\n"
        f"First run `git status --short` and `git diff --stat`, then finish ONLY the remaining work. Do not redo finished edits.\n"
        f"Remaining: {remaining[:1500]}\n"
        f"Gate: run ONLY targeted fast tests ({fast_note}); never full Gate-Full or `sp-verify.py`. Do NOT edit `{plan_rel}`; return `needs_user` on a true BLOCKER.\n"
        f"In `finish`, fill `briefing` (`what`, `why`, `approach`, `nuances`) in plain language for the user walkthrough.\n\n"
        f"## Stage Spec ({stage['rawHeading']})\n{stage['body']}{pack_block}"
    )


def build_retry_prompt(
    stage: dict[str, Any],
    repo_root: Path,
    plan_rel: str,
    failed_cmd: str | None,
    error_tail: str,
    plugin_root: Path | None = None,
) -> str:
    return (
        f"Fix deterministic verification failure after `{stage['id']}` in `{repo_root}` (<=10 turns, batch reads/edits).\n"
        f"Failed check: `{failed_cmd or 'gate'}`. Do NOT edit `{plan_rel}`.\n"
        f"Error tail:\n```\n{error_tail}\n```\n"
        f"Fix the root cause cleanly, verify with the targeted failing command/test only, and report via `finish`."
    )


def build_final_sync_prompt(
    repo_root: Path,
    plugin_root: Path,
    prescan: str,
    changed_files: list[str] | None = None,
    base_sha: str = "",
) -> str:
    scoped = collect_changed_files(repo_root, changed_files, base_sha=base_sha)
    scoped_block = (
        "\n".join(f"- `{p}`" for p in scoped)
        if scoped
        else "(no tracked changed files detected; audit only files flagged in pre-scan)"
    )
    return (
        f"Run a strict read-only scoped `/sp-sync all` audit in `{repo_root}` after automated wave execution (<=10 turns, <=20 `read_file` calls total, 0 re-reads).\n"
        f"Read `~/.gemini/config/plugins/spec-pipeline/references/verticals.md` (`{plugin_root}/references/verticals.md` resolved without shell) "
        f"and inspect ONLY the listed changed files plus directly affected contracts/spec sections via batched parallel 300-600L `read_file` calls.\n"
        f"NEVER scan the entire repository, read whole reference docs, read unrelated mocks/fixtures, or touch dependency/build directories or lockfiles.\n\n"
        f"Changed files ({len(scoped)}):\n{scoped_block}\n\n"
        f"Pre-scan results:\n{prescan}\n\n"
        f"Return <=4 KB via `finish`: dense table of any confirmed P0/P1/P2 drifts with verbatim `file:line`, `Observed Risks`, "
        f"or clean `Checked: N files, 0 drifts` + note that repo is ready for `/sp-ship` (including final browser E2E)."
    )
