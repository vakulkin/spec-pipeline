#!/usr/bin/env python3
"""Shell execution, wrapper stripping, destructive-git detection, and test-command classifiers."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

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


TARGETED_TEST_ARG_RE = re.compile(
    r"\.(?:test|spec)\.[a-zA-Z0-9]+$|(?:^|/)(?:tests?|__tests__|spec|specs)/.+|"
    r"(?:^|/)test_[^/]+\.py$|_test\.(?:py|go|rb|dart|exs|rs)$|Tests?\.(?:php|java|kt|cs|swift)$|Spec\.(?:rb|scala|kt)$",
    re.IGNORECASE,
)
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
    for seg in split_shell_segments(cmd):
        idx = strip_command_wrappers(seg)
        if any(Path(tok).name == "sp-verify.py" for tok in seg[idx:]):
            return True
    return False


def detect_test_command_kind(cmd: str) -> str | None:
    """Return 'full' for full-suite test runs, 'targeted' for scoped test runs, or None."""
    kind: str | None = None
    for seg in split_shell_segments(cmd):
        idx = strip_command_wrappers(seg)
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
        elif bin_name == "cargo" and rest and rest[0] == "test":
            c_args = rest[1:]
            if any(t in ("--test", "--bin", "--lib") or t.startswith("--test=") for t in c_args):
                kind = kind or "targeted"
            else:
                opts_with_val = {"-p", "--package", "--features", "--target", "--manifest-path", "--profile", "--jobs", "-j", "--color"}
                pos_args, i = [], 0
                while i < len(c_args):
                    t = c_args[i]
                    if t in opts_with_val:
                        i += 2
                        continue
                    if t == "--":
                        i += 1
                        continue
                    if not t.startswith("-"):
                        pos_args.append(t)
                    i += 1
                if pos_args:
                    kind = kind or "targeted"
                else:
                    return "full"
        elif bin_name == "rspec" or (bin_name == "bundle" and rest[:2] == ["exec", "rspec"]):
            r_args = rest[2:] if bin_name == "bundle" else rest
            non_flags = [t for t in r_args if not t.startswith("-")]
            if any(t in ("-e", "--example") or t.startswith("--example=") for t in r_args) or any(t not in (".", "./", "spec", "spec/") for t in non_flags):
                kind = kind or "targeted"
            else:
                return "full"
        elif bin_name in ("dotnet", "swift") and rest and rest[0] == "test":
            if any(t == "--filter" or t.startswith("--filter=") for t in rest[1:]):
                kind = kind or "targeted"
            else:
                return "full"
        elif bin_name in ("dart", "flutter") and rest and rest[0] == "test":
            d_args = rest[1:]
            non_flags = [t for t in d_args if not t.startswith("-")]
            if any(t in ("-n", "--name") or t.startswith("--name=") for t in d_args) or any(t not in (".", "./", "test", "test/") for t in non_flags):
                kind = kind or "targeted"
            else:
                return "full"
        elif bin_name in ("mvn", "mvnw") and "test" in rest:
            if any(t.startswith("-Dtest=") for t in rest):
                kind = kind or "targeted"
            else:
                return "full"
        elif bin_name in ("gradle", "gradlew") and "test" in rest:
            if "--tests" in rest:
                kind = kind or "targeted"
            else:
                return "full"
        elif bin_name == "mix" and rest and rest[0] == "test":
            m_args = rest[1:]
            non_flags = [t for t in m_args if not t.startswith("-")]
            if any(t == "--only" or t.startswith("--only=") for t in m_args) or any(t not in (".", "./", "test", "test/") for t in non_flags):
                kind = kind or "targeted"
            else:
                return "full"
    return kind
