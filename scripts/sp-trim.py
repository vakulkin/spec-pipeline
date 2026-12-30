#!/usr/bin/env python3
"""Zero-dependency CLI output compressor and PreToolUse.overwrite builder for spec-pipeline."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _sp_common import GIT_GLOBAL_FLAGS, GIT_GLOBAL_OPTS_WITH_ARG, SHELL_NAMES  # noqa: E402

DEFAULT_MAX_LINES = 80
DEFAULT_MAX_BYTES = 6144
DEFAULT_AUTO_WAIT_MS = 10000
VALID_MODES = {"hybrid", "trim", "off"}

ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
RTK_GIT_SUBCMDS = {"status", "diff", "log"}
READONLY_GIT_SUBCMDS = {
    "status", "diff", "log", "show", "blame", "shortlog",
    "describe", "rev-parse", "ls-files", "ls-tree", "grep", "cat-file",
}
MUTATING_BINS = {
    "rm", "mv", "cp", "mkdir", "rmdir", "touch", "chmod", "chown", "chgrp",
    "ln", "dd", "tee", "install", "truncate", "kill", "pkill", "killall",
    "mktemp", "shred", "unlink", "sudo", "eval", "exec", "source",
}
FIND_MUTATING_FLAGS = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls"}
TRIM_PYTHON_MODS = {"unittest", "pytest", "ruff", "mypy", "flake8", "pylint"}
TRIM_PYTHON_SCRIPTS = {"sp-verify.py", "sp-audit-prep.py", "sp-context.py", "sp-preflight.py"}
TRIM_JS_TOOLS = {"vitest", "jest", "tsc", "eslint", "knip"}
TRIM_BINS = {
    "pytest", "vitest", "jest", "ls", "phpunit", "rspec", "ruff",
    "mypy", "flake8", "pylint", "eslint", "tsc", "semgrep", "knip", "rg", "grep", "find",
    "phpstan", "psalm", "phpcs", "rubocop", "swiftlint", "ktlint", "detekt", "golangci-lint",
    "staticcheck", "shellcheck", "gitleaks", "biome", "oxlint", "vulture", "bandit",
    "tflint", "hadolint", "sqlfluff", "actionlint",
}


def _contains_shell_metachars(cmd: str) -> bool:
    """Return True if cmd contains pipes, redirections, subshells, heredocs, substitutions, or chains."""
    if not cmd or any(tok in cmd for tok in ("\n", "\r", "`", "$(")):
        return True
    in_sq = in_dq = esc = False
    for ch in cmd:
        if esc:
            esc = False
        elif in_sq:
            in_sq = ch != "'"
        elif in_dq:
            esc, in_dq = (ch == "\\"), (ch != '"')
        elif ch == "\\":
            esc = True
        elif ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif ch in "|><();&":
            return True
    return in_sq or in_dq or esc


def _split_env_prefix(tokens: list[str]) -> tuple[dict[str, str], list[str]]:
    env_pairs: dict[str, str] = {}
    idx = 0
    while idx < len(tokens) and ENV_VAR_RE.match(tokens[idx]):
        k, v = tokens[idx].split("=", 1)
        env_pairs[k] = v
        idx += 1
    return env_pairs, tokens[idx:]


def _git_subcommand(rest: list[str]) -> tuple[str, list[str]]:
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok in GIT_GLOBAL_OPTS_WITH_ARG:
            idx += 2
        elif any(tok.startswith(opt + "=") for opt in GIT_GLOBAL_OPTS_WITH_ARG) or tok in GIT_GLOBAL_FLAGS or (tok.startswith("-C") and len(tok) > 2):
            idx += 1
        else:
            break
    return (rest[idx].lower(), rest[idx + 1 :]) if idx < len(rest) else ("", [])


def _is_mutating_or_wrapped(tokens: list[str]) -> bool:
    _, core = _split_env_prefix(tokens)
    if not core:
        return True
    prog, rest = Path(core[0]).name.lower(), core[1:]
    if prog == "rtk" or any(Path(t).name == "sp-trim.py" for t in tokens) or prog in SHELL_NAMES or prog in MUTATING_BINS:
        return True
    if prog == "git":
        sub, sub_rest = _git_subcommand(rest)
        if sub not in READONLY_GIT_SUBCMDS:
            return True
        if sub == "diff" and any(t == "--output" or t.startswith("--output=") for t in sub_rest):
            return True
    if prog == "find" and any(t in FIND_MUTATING_FLAGS for t in rest):
        return True
    return prog in ("sed", "perl") and any(t == "-i" or t.startswith("-i") for t in rest)


def _matches_rtk(tokens: list[str]) -> bool:
    if not tokens or ENV_VAR_RE.match(tokens[0]):
        return False
    prog, rest = Path(tokens[0]).name.lower(), tokens[1:]
    if prog == "git":
        return _git_subcommand(rest)[0] in RTK_GIT_SUBCMDS
    return (
        prog in ("pytest", "vitest", "jest", "ls")
        or (prog in ("npm", "cargo") and bool(rest) and rest[0] == "test")
        or (prog == "docker" and bool(rest) and rest[0] == "ps")
    )


def _matches_trim(tokens: list[str]) -> bool:
    _, core = _split_env_prefix(tokens)
    if not core:
        return False
    if _matches_rtk(core):
        return True
    prog, rest = Path(core[0]).name.lower(), core[1:]
    if prog == "git":
        return _git_subcommand(rest)[0] in READONLY_GIT_SUBCMDS
    if prog in TRIM_BINS:
        return True
    if prog in ("python", "python3"):
        if "-m" in rest:
            m_idx = rest.index("-m")
            if m_idx + 1 < len(rest) and rest[m_idx + 1] in TRIM_PYTHON_MODS:
                return True
        non_flags = [t for t in rest if not t.startswith("-")]
        return bool(non_flags and Path(non_flags[0]).name in TRIM_PYTHON_SCRIPTS)
    if prog in ("npm", "pnpm", "yarn", "bun") and rest:
        sub = rest[0].lower()
        return (
            sub == "test"
            or sub in TRIM_JS_TOOLS
            or (sub == "run" and len(rest) > 1 and rest[1].lower().startswith(("test", "lint", "typecheck", "check")))
            or (sub in ("exec", "dlx", "x") and len(rest) > 1 and Path(rest[1]).name.lower() in TRIM_JS_TOOLS)
        )
    if prog in ("npx", "bunx"):
        non_flags = [t for t in rest if not t.startswith("-")]
        return bool(non_flags and Path(non_flags[0]).name.lower() in TRIM_JS_TOOLS)
    return (
        (prog == "go" and bool(rest) and rest[0] in ("test", "vet"))
        or (prog == "cargo" and bool(rest) and rest[0] in ("test", "check", "clippy"))
        or (prog in ("dotnet", "swift") and bool(rest) and rest[0] == "test")
        or (prog in ("dart", "flutter") and bool(rest) and rest[0] in ("test", "analyze"))
        or (prog == "mix" and bool(rest) and rest[0] in ("test", "credo"))
        or (prog in ("mvn", "mvnw", "gradle", "gradlew") and "test" in rest)
        or (prog == "bundle" and len(rest) >= 2 and rest[0] == "exec" and rest[1] in ("rspec", "rubocop"))
    )


def build_pre_tool_overwrite(
    args: dict[str, Any], limits: dict[str, Any], plugin_root: Path | str, artifact_dir: Path | str | None
) -> dict[str, Any]:
    """Compute PreToolUse.overwrite fields for an allowed run_command call."""
    overwrite: dict[str, Any] = {}
    wait_target = limits.get("autoSyncWaitMs", DEFAULT_AUTO_WAIT_MS)
    if args.get("IsDaemon") is not True and isinstance(wait_target, int) and not isinstance(wait_target, bool) and wait_target > 0:
        cur_wait = args.get("WaitMsBeforeAsync")
        if cur_wait is None or (isinstance(cur_wait, (int, float)) and not isinstance(cur_wait, bool) and cur_wait < wait_target):
            overwrite["WaitMsBeforeAsync"] = wait_target

    mode = str(limits.get("cliCompressionMode", "hybrid")).strip().lower()
    if limits.get("enableCliCompression", True) is not True or mode not in VALID_MODES or mode == "off":
        return overwrite

    raw_cmd = str(args.get("CommandLine") or "").strip()
    if not raw_cmd or _contains_shell_metachars(raw_cmd):
        return overwrite
    try:
        tokens = shlex.split(raw_cmd)
    except ValueError:
        return overwrite
    if not tokens or _is_mutating_or_wrapped(tokens):
        return overwrite

    if mode == "hybrid" and shutil.which("rtk") and _matches_rtk(tokens):
        overwrite["CommandLine"] = f"rtk {raw_cmd}"
        return overwrite

    if _matches_trim(tokens):
        trim_script = Path(plugin_root) / "scripts" / "sp-trim.py"
        if not trim_script.is_file():
            return overwrite
        art = str(artifact_dir or "").strip()
        if art:
            log_dir = Path(art) / "scratch" / "cmd-logs"
        else:
            raw_pd = os.environ.get("PLUGIN_DATA", "").strip()
            log_dir = (Path(raw_pd) if raw_pd else Path.home() / ".gemini" / "antigravity" / "sp-data") / "cmd-logs"
        py_bin = shlex.quote(sys.executable or "python3")
        overwrite["CommandLine"] = f"{py_bin} -B {shlex.quote(str(trim_script))} --log-dir {shlex.quote(str(log_dir))} -- {raw_cmd}"
    return overwrite


def resolve_safe_log_dir(raw_dir: str) -> Path:
    """Resolve --log-dir while rejecting traversal segments and read-only plugin paths."""
    if not raw_dir or not raw_dir.strip():
        raise ValueError("--log-dir is required")
    raw_path = Path(raw_dir.strip()).expanduser()
    if ".." in raw_path.parts:
        raise ValueError("path traversal ('..') is not allowed in --log-dir")
    resolved = raw_path.resolve()
    installed_root = (Path.home() / ".gemini" / "config" / "plugins" / "spec-pipeline").resolve()
    if resolved == installed_root or installed_root in resolved.parents:
        raise ValueError("--log-dir must not point inside the installed plugin directory")
    return resolved


def _write_safe_log(log_dir: Path, cmd_tokens: list[str], content: str) -> Path:
    log_dir.mkdir(parents=True, exist_ok=True)
    raw_prog = Path(cmd_tokens[0]).name if cmd_tokens else "cmd"
    safe_prog = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw_prog).replace("..", "_").strip("._-")[:32] or "cmd"
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for seq in range(100):
        suffix = "" if seq == 0 else f"-{seq}"
        candidate = (log_dir / f"{stamp}-{os.getpid()}{suffix}-{safe_prog}.log").resolve()
        if candidate.parent != log_dir:
            raise ValueError("resolved log path escaped --log-dir")
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(content)
        return candidate
    raise OSError("failed to allocate unique log file")


def _fit_line_bytes(line: str, max_b: int) -> str:
    raw = line.encode("utf-8", errors="replace")
    if len(raw) <= max_b:
        return line
    if max_b <= 3:
        return raw[:max_b].decode("utf-8", errors="ignore")
    return raw[: max_b - 3].decode("utf-8", errors="ignore") + "..."


def format_bounded_summary(
    raw_output: str, exit_code: int, log_path: Path, max_lines: int = DEFAULT_MAX_LINES, max_bytes: int = DEFAULT_MAX_BYTES
) -> str:
    """Compress command output to <= max_lines and <= max_bytes while always referencing log_path."""
    lines = raw_output.splitlines()
    total_lines = len(lines)
    total_bytes = len(raw_output.encode("utf-8", errors="replace"))
    footer = f"[sp-trim] exit={exit_code} lines={total_lines} bytes={total_bytes} log={log_path}"
    if max_lines <= 1 or max_bytes <= len(footer.encode("utf-8")) + 2:
        return _fit_line_bytes(footer, max(0, max_bytes - 1)) + "\n"

    body_budget_lines = max_lines - 1
    if total_lines <= body_budget_lines:
        body = list(lines)
    else:
        head_n = max(1, (body_budget_lines - 1) // 4)
        tail_n = max(1, body_budget_lines - 1 - head_n)
        body = [*lines[:head_n], f"... ({total_lines - head_n - tail_n} lines omitted) ...", *lines[-tail_n:]]

    body_budget_bytes = max(0, max_bytes - (len(footer.encode("utf-8")) + 1))
    while body and len(("\n".join(body) + "\n").encode("utf-8")) > body_budget_bytes:
        if len(body) > 1:
            body.pop(0)
        else:
            body[0] = _fit_line_bytes(body[0], max(0, body_budget_bytes - 1))
            break

    out = "\n".join([*body, footer]) + "\n"
    return (_fit_line_bytes(footer, max(0, max_bytes - 1)) + "\n") if len(out.encode("utf-8")) > max_bytes else out


def _parse_cli_args(argv: list[str]) -> tuple[argparse.Namespace, list[str]]:
    has_sep = "--" in argv
    opt_argv, cmd = (argv[: argv.index("--")], argv[argv.index("--") + 1 :]) if has_sep else (argv, [])
    parser = argparse.ArgumentParser(description="Run a command, log full output, emit bounded summary.")
    parser.add_argument("--log-dir", required=True, help="Directory for full raw command logs.")
    parser.add_argument("--max-lines", type=int, default=DEFAULT_MAX_LINES)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    if not has_sep:
        parser.add_argument("cmd", nargs=argparse.REMAINDER)
    ns = parser.parse_args(opt_argv)
    if not has_sep:
        cmd = list(ns.cmd or [])
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
    return ns, cmd


def main(argv: list[str] | None = None) -> int:
    ns, cmd = _parse_cli_args(sys.argv[1:] if argv is None else argv)
    if not cmd or ns.max_lines < 1 or ns.max_bytes < 64:
        print("sp-trim: invalid command or bounds", file=sys.stderr)
        return 2
    try:
        log_dir = resolve_safe_log_dir(ns.log_dir)
    except ValueError as exc:
        print(f"sp-trim: {exc}", file=sys.stderr)
        return 2

    env_over, exec_cmd = _split_env_prefix(cmd)
    if not exec_cmd:
        print("sp-trim: missing executable command", file=sys.stderr)
        return 2
    env = {**os.environ, **env_over}

    try:
        proc = subprocess.run(exec_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", check=False)
        raw_out, rc = proc.stdout or "", proc.returncode
    except FileNotFoundError:
        raw_out, rc = f"sp-trim: command not found: {exec_cmd[0]}\n", 127
    except OSError as exc:
        raw_out, rc = f"sp-trim: execution failed: {exc}\n", 126

    try:
        log_path = _write_safe_log(log_dir, exec_cmd, raw_out)
    except (OSError, ValueError) as exc:
        print(f"sp-trim: log write failed: {exc}", file=sys.stderr)
        return rc if rc != 0 else 2

    sys.stdout.write(format_bounded_summary(raw_out, rc, log_path, ns.max_lines, ns.max_bytes))
    sys.stdout.flush()
    return rc


if __name__ == "__main__":
    sys.exit(main())
