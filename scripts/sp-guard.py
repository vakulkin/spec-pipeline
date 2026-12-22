#!/usr/bin/env python3
"""Deterministic Spec Pipeline Safety Governor (PreToolUse / PostToolUse / Stop)."""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterator

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _sp_common import (  # noqa: E402
    COMMAND_WRAPPERS,
    SHELL_NAMES,
    SHELL_SEPARATORS,
    atomic_write_text,
    shell_c_script as _shell_c_script,
    split_shell_segments as _split_shell_segments,
    strip_command_wrappers as _strip_wrappers,
)

from _sp_session_hooks import (  # noqa: E402
    DEFAULT_SESSION_LIMITS,
    handle_pre_invocation,
    handle_session_start,
    merge_session_policy_limits,
)
try:
    import fcntl
except ImportError:  # pragma: no cover (non-POSIX fallback)
    fcntl = None  # type: ignore[assignment]

PLUGIN_ROOT = Path(os.environ.get("PLUGIN_ROOT") or SCRIPT_DIR.parent).resolve()
DEFAULT_POLICY_PATH = PLUGIN_ROOT / "config" / "guard-policy.json"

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
STOP_TOTAL_BUDGET_SEC = 17.0
WORKTREE_WIPE_PATHSPECS = {".", "./", ":/"}  # `git checkout [<ref>] .` discards every uncommitted edit under the pathspec


def data_dir() -> Path:
    raw = os.environ.get("PLUGIN_DATA", "").strip()
    return Path(raw) if raw else (Path.home() / ".gemini" / "antigravity" / "sp-data")


def load_policy() -> dict[str, Any]:
    """Load guard limits merged with optional $PLUGIN_DATA/guard-policy.json."""
    limits: dict[str, Any] = {
        "maxConsecutiveToolFailures": 2,
        "maxEditedTestFilesPerTurn": 6,
        "maxFullTestRunsWithoutTargeted": 1,
        "allowSwarmByDefault": False,
        "swarmOptInTokens": ["/teamwork", "/swarm", "swarm-ok"],
        "requireStopVerifyOnWrite": True,
        "maxStopVerifyContinues": 2,
        **{k: list(v) if isinstance(v, list) else v for k, v in DEFAULT_SESSION_LIMITS.items()},
    }
    for cfg_path in (DEFAULT_POLICY_PATH, data_dir() / "guard-policy.json"):
        if not cfg_path.is_file():
            continue
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(loaded, dict) or not isinstance(loaded.get("limits"), dict):
            continue
        raw_lim = loaded["limits"]
        if isinstance(raw_lim.get("maxConsecutiveToolFailures"), int) and raw_lim["maxConsecutiveToolFailures"] >= 1:
            limits["maxConsecutiveToolFailures"] = raw_lim["maxConsecutiveToolFailures"]
        if isinstance(raw_lim.get("maxEditedTestFilesPerTurn"), int) and raw_lim["maxEditedTestFilesPerTurn"] >= 0:
            limits["maxEditedTestFilesPerTurn"] = raw_lim["maxEditedTestFilesPerTurn"]
        if isinstance(raw_lim.get("maxFullTestRunsWithoutTargeted"), int) and raw_lim["maxFullTestRunsWithoutTargeted"] >= 0:
            limits["maxFullTestRunsWithoutTargeted"] = raw_lim["maxFullTestRunsWithoutTargeted"]
        if isinstance(raw_lim.get("allowSwarmByDefault"), bool):
            limits["allowSwarmByDefault"] = raw_lim["allowSwarmByDefault"]
        if isinstance(raw_lim.get("requireStopVerifyOnWrite"), bool):
            limits["requireStopVerifyOnWrite"] = raw_lim["requireStopVerifyOnWrite"]
        if isinstance(raw_lim.get("maxStopVerifyContinues"), int) and raw_lim["maxStopVerifyContinues"] >= 0:
            limits["maxStopVerifyContinues"] = raw_lim["maxStopVerifyContinues"]
        if isinstance((raw_toks := raw_lim.get("swarmOptInTokens")), list):
            clean_toks = [str(t).strip().lower() for t in raw_toks if isinstance(t, str) and len(t.strip()) >= 2]
            if clean_toks:
                limits["swarmOptInTokens"] = clean_toks
        merge_session_policy_limits(raw_lim, limits)
    return {"limits": limits}


def state_file_for(conversation_id: str) -> Path:
    safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", conversation_id or "default")[:80] or "default"
    return data_dir() / "guard" / f"{safe}.json"


@contextlib.contextmanager
def state_lock(path: Path) -> Iterator[None]:
    """Acquire an advisory flock around per-conversation state read/write."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(path.with_suffix(".lock"), "a+", encoding="utf-8")
    try:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


def load_state(path: Path, last_user_input: str) -> dict[str, Any]:
    st: dict[str, Any] = {
        "consecutiveFailures": 0,
        "failedTargets": {},
        "editedTestFiles": [],
        "fullTestRuns": 0,
        "dirtySinceTargetedTest": False,
        "dirtyWrite": False,
        "editedFiles": [],
        "stopContinues": 0,
        "lastUserInput": last_user_input,
        "reads": {},
        "seenCompacts": 0,
        "ctxNotifiedBucket": "",
    }
    if path.is_file() and not path.is_symlink():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw_reads = loaded.get("reads")
                if isinstance(raw_reads, dict):  # read log survives new prompts: it tracks the whole conversation
                    st["reads"] = {str(k): v for k, v in raw_reads.items() if isinstance(v, list)}
                st["seenCompacts"] = max(0, int(loaded.get("seenCompacts") or 0))
                st["ctxNotifiedBucket"] = str(loaded.get("ctxNotifiedBucket") or "")
                for tk in ("txPath", "txSize", "txPrompts", "txCompacts"):
                    if tk in loaded:
                        st[tk] = loaded[tk]
                st["consecutiveFailures"] = int(loaded.get("consecutiveFailures") or 0)
                st["dirtyWrite"] = bool(loaded.get("dirtyWrite", False))
                st["stopContinues"] = max(0, int(loaded.get("stopContinues") or 0))
                raw_ef = loaded.get("editedFiles")
                if isinstance(raw_ef, list):
                    st["editedFiles"] = [str(x) for x in raw_ef if isinstance(x, str)]
                st["fullTestRuns"] = int(loaded.get("fullTestRuns") or 0)
                st["dirtySinceTargetedTest"] = bool(loaded.get("dirtySinceTargetedTest", False))
                st["lastUserInput"] = str(loaded.get("lastUserInput") or "")
                raw_et = loaded.get("editedTestFiles")
                if isinstance(raw_et, list):
                    st["editedTestFiles"] = [str(x) for x in raw_et if isinstance(x, str)]
                raw_ft = loaded.get("failedTargets")
                if isinstance(raw_ft, dict):
                    st["failedTargets"] = {
                        str(k): int(v)
                        for k, v in raw_ft.items()
                        if isinstance(k, str) and isinstance(v, int) and v > 0
                    }
        except (OSError, ValueError, TypeError):
            pass
    if st.get("lastUserInput") != last_user_input:  # new user prompt: per-turn state (incl. dirtyWrite) starts clean
        st["consecutiveFailures"] = 0
        st["failedTargets"] = {}
        st["editedTestFiles"] = []
        st["fullTestRuns"] = 0
        st["dirtySinceTargetedTest"] = False
        st["dirtyWrite"] = False
        st["editedFiles"] = []
        st["stopContinues"] = 0
        st["lastUserInput"] = last_user_input
    return st


def save_state(path: Path, state: dict[str, Any]) -> None:
    if not path.is_symlink():
        atomic_write_text(path, json.dumps(state, ensure_ascii=False) + "\n")


def _resolve_in_workspaces(target_path: str, workspaces: list[str]) -> str | None:
    if not target_path or not workspaces:
        return None
    raw_p = Path(target_path)
    for ws in workspaces:
        try:
            wsp = Path(ws).resolve()
            tp = raw_p.resolve() if raw_p.is_absolute() else (wsp / raw_p).resolve()
            if tp == wsp or wsp in tp.parents:
                return tp.as_posix()
        except OSError:
            continue
    return None


def is_in_workspaces(target_path: str, workspaces: list[str]) -> bool:
    return _resolve_in_workspaces(target_path, workspaces) is not None


FILE_PATH_KEYS = ("Path", "path", "TargetFile", "file_path", "AbsolutePath")
FILE_TOOLS = ("edit_file", "write_file", "read_file")
MAX_SHELL_DEPTH = 3


def _extract_file_path(args: dict[str, Any]) -> str:
    for key in FILE_PATH_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _target_key(tool_name: str, args: dict[str, Any], workspaces: list[str] | None = None) -> str:
    """Stop-loss key. edit/write/read share `file:<path>` so write_file cannot bypass an edit_file stop-loss.

    With `workspaces`, relative and absolute spellings of one in-workspace file collapse to `file:<rel-posix>`."""
    if tool_name in FILE_TOOLS:
        raw_p = _extract_file_path(args)
        if not raw_p:
            return "file:<empty>"
        for ws in workspaces or []:
            try:
                wsp = Path(ws).resolve()
                tp = Path(raw_p).resolve() if os.path.isabs(raw_p) else (wsp / raw_p).resolve()
            except (OSError, RuntimeError, ValueError):
                continue
            if tp == wsp or wsp in tp.parents:
                return f"file:{tp.relative_to(wsp).as_posix()}"
        return f"file:{os.path.normpath(raw_p).replace(chr(92), '/')}"
    if tool_name == "run_command":
        return f"run_command:{' '.join(str(args.get('CommandLine') or '').split())[:80]}"
    return tool_name


READ_LOG_CAP = 300  # max files tracked per conversation (oldest dropped first)
READ_CHUNK_LINES = 800  # read_file returns at most this many lines when EndLine is omitted


def _abs_file(raw_path: str, workspaces: list[str]) -> Path | None:
    p = Path(raw_path)
    if p.is_absolute():
        return p
    return Path(workspaces[0]) / p if workspaces else None


def _read_span(args: dict[str, Any]) -> tuple[int, int] | None:
    """(start, end) lines one read_file call returns; None when it cannot be modelled (byte-offset continuation)."""
    if args.get("ByteOffset"):
        return None
    try:
        start = max(1, int(args.get("StartLine") or 1))
        end = int(args.get("EndLine") or 0)
    except (TypeError, ValueError):
        return None
    return start, (end if end >= start else start + READ_CHUNK_LINES - 1)


def _file_mtime(path: Path | None) -> int | None:
    try:
        return path.stat().st_mtime_ns if path else None
    except OSError:
        return None


def _already_read(state: dict[str, Any], args: dict[str, Any], workspaces: list[str]) -> str | None:
    """Warning text when the same unchanged line range of a file was already read in this conversation."""
    span = _read_span(args)
    raw_p = _extract_file_path(args)
    if span is None or not raw_p:
        return None
    mtime = _file_mtime(_abs_file(raw_p, workspaces))
    if mtime is None:
        return None
    for start, end, seen_mtime in (state.get("reads") or {}).get(_target_key("read_file", args, workspaces), []):
        if seen_mtime == mtime and start <= span[0] and end >= span[1]:
            return (
                f"Already read in this conversation (lines {start}-{end}, file unchanged since). "
                "Reuse that content instead of re-reading; re-read only if it is no longer in your context."
            )
    return None


def _record_read(state: dict[str, Any], args: dict[str, Any], workspaces: list[str]) -> None:
    span = _read_span(args)
    raw_p = _extract_file_path(args)
    if span is None or not raw_p:
        return
    mtime = _file_mtime(_abs_file(raw_p, workspaces))
    if mtime is None:
        return
    key = _target_key("read_file", args, workspaces)
    reads = dict(state.get("reads") or {})
    spans = [s for s in reads.pop(key, []) if len(s) == 3 and s[2] == mtime]
    spans.append([span[0], span[1], mtime])
    reads[key] = spans[-20:]  # re-inserted last = most recent; per-file history bounded
    while len(reads) > READ_LOG_CAP:
        reads.pop(next(iter(reads)))
    state["reads"] = reads


def _forget_reads(state: dict[str, Any], args: dict[str, Any], workspaces: list[str]) -> None:
    reads = dict(state.get("reads") or {})
    if reads.pop(_target_key("read_file", args, workspaces), None) is not None:
        state["reads"] = reads


TEST_FILE_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__)/|\.(?:test|spec)\.[a-zA-Z0-9]+$|(?:^|/)test_[^/]+\.py$",
    re.IGNORECASE,
)
TARGETED_TEST_ARG_RE = re.compile(
    r"\.(?:test|spec)\.[a-zA-Z0-9]+$|(?:^|/)(?:tests?|__tests__)/.+|"
    r"(?:^|/)test_[^/]+\.py$|_test\.(?:py|go|rb)$|Test\.php$|Spec\.rb$|Tests?\.(?:java|kt|cs)$",
    re.IGNORECASE,
)


def _is_test_file(target_key: str) -> bool:
    raw = target_key[5:] if target_key.startswith("file:") else target_key
    return bool(TEST_FILE_RE.search(raw))


def _is_doc_only_path(target_key: str) -> bool:
    raw = (target_key[5:] if target_key.startswith("file:") else target_key).replace("\\", "/").lstrip("./")
    low = raw.lower()
    return low.endswith((".md", ".txt")) or low.startswith("docs/")


WAVE_WORKER_PROMPT_RE = re.compile(
    r"^(?:<USER_REQUEST>\s*)?(?:Execute ONLY|Continue|Fix deterministic verification failure after)\s+`[^`]+`\s+in\s+`"
)


def _is_subagent_or_wave_worker(payload: dict[str, Any], last_user: str) -> bool:
    """True inside sp-wave-worker or an explicit subagent (no invoke_subagent delegation out of main context)."""
    if payload.get("isSubagent") is True:
        return True
    for key in ("agentName", "subagentName", "subagentType", "agentType"):
        if str(payload.get(key) or "").strip() == "sp-wave-worker":
            return True
    return bool(WAVE_WORKER_PROMPT_RE.search(last_user.lstrip()))


JS_TEST_SUBCMDS = {"run", "watch", "dev", "bench", "typecheck", "related", "list"}
JS_TEST_FILTER_OPTS = {"-t", "--testnamepattern", "--testpathpattern", "--grep", "-g"}
JS_TEST_OPTS_WITH_ARG = {
    "-c", "--config", "-r", "--root", "--dir", "--reporter", "--reporters", "--outputfile",
    "--pool", "--maxworkers", "--minworkers", "--maxconcurrency", "--environment", "--env",
    "--mode", "--project", "--shard", "--testtimeout", "--hooktimeout", "--bail",
    "--coverage.reporter", "--sequence.seed", "--setupfiles", "--timeout",
}
JS_BROAD_ARGS = {".", "./", "tests", "tests/", "test", "test/", "__tests__", "__tests__/"}


def _has_targeted_js_arg(tokens: list[str]) -> bool:
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if tok == "--":
            i += 1
            continue
        if low in JS_TEST_FILTER_OPTS or any(low.startswith(opt + "=") for opt in JS_TEST_FILTER_OPTS):
            return True
        if low in JS_TEST_OPTS_WITH_ARG:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if low in JS_TEST_SUBCMDS or low in JS_BROAD_ARGS:
            i += 1
            continue
        return True
    return False


def _ran_sp_verify(cmd: str) -> bool:
    for seg in _split_shell_segments(cmd):
        idx = _strip_wrappers(seg)
        if any(Path(tok).name == "sp-verify.py" for tok in seg[idx:]):
            return True
    return False


def detect_test_command_kind(cmd: str) -> str | None:
    """Return 'full' for full-suite test runs, 'targeted' for scoped test runs, or None."""
    kind: str | None = None
    for seg in _split_shell_segments(cmd):
        idx = _strip_wrappers(seg)
        if idx >= len(seg):
            continue
        bin_name = Path(seg[idx]).name.lower()
        rest = seg[idx + 1 :]
        if bin_name in ("npm", "pnpm", "yarn", "bun"):
            non_flag_idx = [(i, t) for i, t in enumerate(rest) if not t.startswith("-")]
            sub = [t for _, t in non_flag_idx]
            rest_after, sub_after = rest, sub
            if sub and (sub[0] in ("exec", "dlx") or (bin_name == "bun" and sub[0] == "x")):
                cut = non_flag_idx[0][0] + 1
                rest_after = rest[cut:]
                sub_after = sub[1:]
            if sub_after[:2] == ["run", "test"] or (bin_name != "bun" and sub_after[:1] == ["test"]):
                if "--" in rest_after and _has_targeted_js_arg(rest_after[rest_after.index("--") + 1 :]):
                    kind = kind or "targeted"
                else:
                    return "full"
            elif bin_name == "bun" and sub_after[:1] == ["test"]:
                pos = rest_after.index("test")
                if _has_targeted_js_arg(rest_after[pos + 1 :]):
                    kind = kind or "targeted"
                else:
                    return "full"
            elif sub_after[:2] in (["run", "test:unit"], ["run", "test:integration"]):
                return "full"
            elif sub_after and sub_after[0] in ("vitest", "jest"):
                pos = rest_after.index(sub_after[0])
                if _has_targeted_js_arg(rest_after[pos + 1 :]):
                    kind = kind or "targeted"
                else:
                    return "full"
        elif bin_name in ("npx", "bunx", "vitest", "jest"):
            args: list[str] = []
            if bin_name in ("npx", "bunx"):
                non_flag_idx = [(i, t) for i, t in enumerate(rest) if not t.startswith("-")]
                if non_flag_idx and Path(non_flag_idx[0][1]).name.lower() in ("vitest", "jest"):
                    args = rest[non_flag_idx[0][0] + 1 :]
                else:
                    continue
            else:
                args = rest
            if _has_targeted_js_arg(args):
                kind = kind or "targeted"
            else:
                return "full"
        elif bin_name == "pytest" or (bin_name in ("python", "python3") and "-m" in rest):
            py_args: list[str] | None = None
            if bin_name == "pytest":
                py_args = rest
            else:
                m_idx = rest.index("-m")
                if m_idx + 1 < len(rest) and rest[m_idx + 1] in ("pytest", "unittest"):
                    py_args = rest[m_idx + 2 :]
            if py_args is not None:
                non_flags = [t for t in py_args if not t.startswith("-")]
                if any("*" not in t and (TARGETED_TEST_ARG_RE.search(t) or "::" in t or t.endswith(".py")) for t in non_flags):
                    kind = kind or "targeted"
                else:
                    return "full"
        elif bin_name == "phpunit":
            non_flags = [t for t in rest if not t.startswith("-")]
            if any(TARGETED_TEST_ARG_RE.search(t) or t.endswith(".php") for t in non_flags):
                kind = kind or "targeted"
            else:
                return "full"
        elif bin_name == "go" and rest and rest[0] == "test":
            go_args = rest[1:]
            non_flags = [t for t in go_args if not t.startswith("-")]
            if "-run" in go_args or any(t.startswith("-run=") for t in go_args) or any(t not in ("./...", "...") for t in non_flags):
                kind = kind or "targeted"
            else:
                return "full"
    return kind


def detect_destructive_git(cmd: str, _depth: int = 0) -> str | None:
    """Return canonical destructive git label if cmd (or a `bash -c` sub-script) contains a destructive git invocation."""
    for seg in _split_shell_segments(cmd):
        idx = _strip_wrappers(seg)
        if idx < len(seg) and Path(seg[idx]).name.lower() in SHELL_NAMES:
            inner = _shell_c_script(seg[idx + 1 :])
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


def handle_pre_tool_use(payload: dict[str, Any], policy: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tool_name = str(tc.get("name") or "")
    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    last_user = str(payload.get("lastUserInput") or "")
    workspaces = [str(w) for w in (payload.get("workspacePaths") or []) if w]
    limits = policy.get("limits") or {}

    if tool_name == "run_command":
        cmd = str(args.get("CommandLine") or "")
        label = detect_destructive_git(cmd)
        if label and not is_affirmative_opt_in(last_user, label):
            return {
                "decision": "deny",
                "reason": f"Blocked destructive git command ({label}) unless explicitly requested in user prompt.",
            }
        max_full = int(limits.get("maxFullTestRunsWithoutTargeted", 1))
        if (
            max_full > 0
            and detect_test_command_kind(cmd) == "full"
            and int(state.get("fullTestRuns") or 0) >= max_full
            and bool(state.get("dirtySinceTargetedTest", False))
        ):
            return {
                "decision": "deny",
                "reason": (
                    "Full test suite already ran this turn. Verify edits with a targeted "
                    "test command (Gate-Fast) first, then run the full test suite (Gate-Full) once at the final gate."
                ),
            }

    if tool_name == "swarm" and args.get("action") == "add":
        allow_default = bool(limits.get("allowSwarmByDefault", False))
        opt_tokens = limits.get("swarmOptInTokens") or []
        if not allow_default and not any(is_affirmative_opt_in(last_user, tok) for tok in opt_tokens):
            return {
                "decision": "deny",
                "reason": "Blocked quota-heavy native swarm add without /teamwork, /swarm, or swarm-ok opt-in.",
            }

    max_failures = int(limits.get("maxConsecutiveToolFailures", 2))
    failures = int(state.get("consecutiveFailures") or 0)
    ft = state.get("failedTargets") if isinstance(state.get("failedTargets"), dict) else {}
    if tool_name in ("edit_file", "write_file"):
        key = _target_key(tool_name, args, workspaces)
        target_fails = int(ft.get(key) or 0)
        if target_fails >= max_failures or failures >= max_failures * 3:
            hint = _extract_file_path(args) or key if target_fails >= max_failures else "the target file"
            return {
                "decision": "deny",
                "reason": (
                    f"Stop-loss triggered after repeated failures on '{hint}'. "
                    f"Switch to Gate: CLOSED and call read_file on '{hint}' to inspect current contents and unblock editing."
                ),
            }
        max_test_files = int(limits.get("maxEditedTestFilesPerTurn", 6))
        edited_tests = state.get("editedTestFiles") if isinstance(state.get("editedTestFiles"), list) else []
        if (
            max_test_files > 0
            and not _is_subagent_or_wave_worker(payload, last_user)
            and _is_test_file(key)
            and key not in edited_tests
            and len(edited_tests) >= max_test_files
        ):
            return {
                "decision": "deny",
                "reason": (
                    f"Bulk test edit limit ({max_test_files} test files per turn) reached in main context. "
                    "Delegate remaining test updates to invoke_subagent (Model='flash') or run_workflow to avoid context bloat."
                ),
            }

    if tool_name == "read_file" and _target_key(tool_name, args, workspaces) not in ft:
        if (warning := _already_read(state, args, workspaces)):  # advisory only: never blocks
            return {"decision": "allow", "reason": warning}

    return {"decision": "allow"}


def handle_post_tool_use(payload: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    tc = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tool_name = str(tc.get("name") or "")
    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
    err = str(payload.get("error") or "").strip()
    workspaces = [str(w) for w in (payload.get("workspacePaths") or []) if w]

    if tool_name == "read_file":
        if not err:  # a successful read-only diagnostic unblocks editing that file and clears the global streak
            state["consecutiveFailures"] = 0
            ft = dict(state.get("failedTargets") or {})
            ft.pop(_target_key(tool_name, args, workspaces), None)
            state["failedTargets"] = ft
            _record_read(state, args, workspaces)
        return {}

    if tool_name in ("run_command", "edit_file", "write_file"):
        key = _target_key(tool_name, args, workspaces)
        ft = dict(state.get("failedTargets") or {})
        if tool_name == "run_command":
            cmd_str = str(args.get("CommandLine") or "")
            test_kind = detect_test_command_kind(cmd_str)
            if test_kind == "full":
                state["fullTestRuns"] = int(state.get("fullTestRuns") or 0) + 1
                state["dirtySinceTargetedTest"] = False
            elif test_kind == "targeted" and not err:
                state["dirtySinceTargetedTest"] = False
            if not err and _ran_sp_verify(cmd_str):
                state["dirtyWrite"] = False
                state["editedFiles"] = []
                state["stopContinues"] = 0
        if err:
            state["consecutiveFailures"] = int(state.get("consecutiveFailures") or 0) + 1
            ft[key] = int(ft.get(key) or 0) + 1
        else:
            state["consecutiveFailures"] = 0
            ft.pop(key, None)
            if tool_name in ("edit_file", "write_file") and (resolved := _resolve_in_workspaces(_extract_file_path(args), workspaces)):
                state["dirtyWrite"] = True
                state["stopContinues"] = 0
                edited_files = list(state.get("editedFiles") or [])
                if resolved not in edited_files:
                    edited_files.append(resolved)
                state["editedFiles"] = edited_files[-200:]
                if not _is_doc_only_path(key):
                    state["dirtySinceTargetedTest"] = True
                _forget_reads(state, args, workspaces)
                if _is_test_file(key):
                    edited_tests = list(state.get("editedTestFiles") or [])
                    if key not in edited_tests:
                        edited_tests.append(key)
                        state["editedTestFiles"] = edited_tests
        state["failedTargets"] = ft

    return {}


def _extract_error_lines(proc: subprocess.CompletedProcess[str]) -> str:
    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip().splitlines()
    err_lines = [ln for ln in combined if ln.startswith("ERR:") or ln.startswith("FAIL:")]
    if err_lines:
        return "; ".join(err_lines[:4])
    return combined[-1] if combined else f"exit {proc.returncode}"


def handle_stop(payload: dict[str, Any], policy: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    limits = policy.get("limits") or {}
    if (
        payload.get("continuationActive")
        or payload.get("terminationReason") != "NO_TOOL_CALL"
        or not state.get("dirtyWrite")
        or not limits.get("requireStopVerifyOnWrite", True)
    ):
        return {"decision": "allow"}

    max_stop = int(limits.get("maxStopVerifyContinues", 2))
    if int(state.get("stopContinues") or 0) >= max_stop:
        state["dirtyWrite"] = False
        state["editedFiles"] = []
        return {"decision": "allow"}

    deadline = time.monotonic() + STOP_TOTAL_BUDGET_SEC
    issues: list[str] = []
    verify_py = PLUGIN_ROOT / "scripts" / "sp-verify.py"

    for raw_ws in payload.get("workspacePaths") or []:
        ws = Path(str(raw_ws))
        if not ws.is_dir():
            continue
        has_mem = any(
            (ws / p).exists()
            for p in ("AGENTS.md", "docs/SPEC.md", "docs/DECISIONS.md", "docs/PLAN.md", "docs/specs", "spec.html")
        )
        if has_mem and verify_py.is_file():
            ws_res = ws.resolve()
            ws_files: list[str] = []
            for raw_f in state.get("editedFiles") or []:
                try:
                    ws_files.append(Path(raw_f).resolve().relative_to(ws_res).as_posix())
                except (OSError, ValueError, RuntimeError):
                    continue
            rem = max(1.0, min(6.0, deadline - time.monotonic()))
            try:
                proc = subprocess.run(
                    [sys.executable, "-B", str(verify_py), str(ws), "--files", *ws_files],
                    capture_output=True, text=True, timeout=rem, check=False,
                )
                if proc.returncode != 0:
                    issues.append(f"sp-verify failed in {ws}: {_extract_error_lines(proc)}")
            except (OSError, subprocess.TimeoutExpired):
                pass  # fail-open on scanner timeout/error so slow trees never wedge Stop in a loop

    if issues:
        state["stopContinues"] = int(state.get("stopContinues") or 0) + 1
        return {"decision": "continue", "reason": "Stop verification gate caught issues:\n" + "\n".join(issues)}

    state["dirtyWrite"] = False
    state["editedFiles"] = []
    state["stopContinues"] = 0
    return {"decision": "allow"}


def main() -> int:
    try:
        return _main()
    except Exception:  # a governor crash must never wedge the agent loop: fail open
        print(json.dumps({"decision": "allow"}))
        return 0


def _main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        print(json.dumps({"decision": "allow"}))
        return 0
    try:
        payload = json.loads(raw)
    except ValueError:
        print(json.dumps({"decision": "allow"}))
        return 0
    if not isinstance(payload, dict):
        print(json.dumps({"decision": "allow"}))
        return 0
    event = str(payload.get("hookEventName") or "")
    try:
        policy = load_policy()
        conv_id = str(payload.get("conversationId") or "default")
        last_user = str(payload.get("lastUserInput") or "")
        s_path = state_file_for(conv_id)
        with state_lock(s_path):
            state = load_state(s_path, last_user)
            if event == "PreToolUse":
                out = handle_pre_tool_use(payload, policy, state)
            elif event == "PostToolUse":
                out = handle_post_tool_use(payload, state)
                save_state(s_path, state)
            elif event == "Stop":
                out = handle_stop(payload, policy, state)
                save_state(s_path, state)
            elif event == "PreInvocation":
                out, changed = handle_pre_invocation(payload, policy, state, _is_subagent_or_wave_worker(payload, last_user), PLUGIN_ROOT)
                if changed:
                    save_state(s_path, state)
            elif event == "SessionStart":
                out = handle_session_start(payload, policy, PLUGIN_ROOT, _is_subagent_or_wave_worker(payload, last_user))
            else:
                out = {}
    except Exception:
        out = {} if event in ("PreInvocation", "SessionStart") else {"decision": "allow"}
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
