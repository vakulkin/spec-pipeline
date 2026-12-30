#!/usr/bin/env python3
"""Shared test helpers and constants for Spec Pipeline unittest modules."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PLUGIN_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from _sp_audit_tools import parse_semgrep_results  # noqa: E402, F401
import _sp_waves as waves  # noqa: E402, F401


def run_script(
    script_name: str, args: list[str], stdin_data: str | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPTS_DIR / script_name), *args],
        input=stdin_data,
        capture_output=True,
        text=True,
        timeout=15,
        env=merged_env,
        check=False,
    )


def _git(repo: Path, *argv: str) -> None:
    subprocess.run(["git", "-C", str(repo), *argv], capture_output=True, text=True, timeout=15, check=True)


def _make_ignore_repo(td: str) -> Path:
    repo = Path(td)
    _git(repo, "init", "-q")
    (repo / "src").mkdir()
    (repo / "custom_cache").mkdir()
    (repo / "src" / "app.ts").write_text("export function VisibleFn() {}\n// @spec BR-001\n", encoding="utf-8")
    (repo / "custom_cache" / "ignored_sym.ts").write_text("export function IgnoredSecretFn() {}\n// @spec BR-999\n", encoding="utf-8")
    (repo / ".gitignore").write_text("custom_cache/\n", encoding="utf-8")
    return repo


def _load_script(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_exe(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(0o755)


FAKE_SCANNER = (
    "import json, os, sys\n"
    "log = os.environ.get('SP_FAKE_LOG')\n"
    "if log:\n"
    "    open(log, 'a').write(os.path.basename(sys.argv[0]) + ' ' + json.dumps(sys.argv[1:]) + '\\n')\n"
    "if '--report-path' in sys.argv:\n"
    "    open(sys.argv[sys.argv.index('--report-path') + 1], 'w').write('[]')\n"
    "print(json.dumps({'results': []}))\n"
)


def _run_runner(args: dict, agent_fn) -> tuple[dict, list[str]]:
    """Execute sp-wave-runner.py with mocked workflow globals (agent/log/phase/args/WORKSPACES)."""
    logs: list[str] = []
    runner = PLUGIN_ROOT / "scripts" / "sp-wave-runner.py"
    code = compile(runner.read_text(encoding="utf-8"), str(runner), "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
    ns = {
        "__name__": "sp_wave_runner_under_test",
        "args": {"plugin_root": str(PLUGIN_ROOT), **args},
        "WORKSPACES": [],
        "log": logs.append,
        "phase": lambda *_a, **_k: None,
        "agent": agent_fn,
    }
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        asyncio.run(eval(code, ns))
    return json.loads(buf.getvalue()), logs


def _make_agent(repo: Path, files: list[tuple[str, int]], roles: list[str]):
    async def agent(prompt, schema=None, role="", type_name="", workspace="", model=""):
        roles.append(role)
        if role.startswith("Wave "):
            for rel, n_lines in files:
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_text("const x = 1;\n" * n_lines, encoding="utf-8")
            return {"status": "done", "summary": "implemented", "blocker": "", "changed_files": [r for r, _ in files]}
        if role.startswith("Fix "):
            return {"status": "done", "summary": "fixed", "blocker": "", "changed_files": []}
        return "audit ok"

    return agent


PLAN_ONE = "# Plan\n\n## Stage-1 [ ] Build\nTarget files:\n- src/a.ts\n- src/b.ts\n"


def _init_feature_repo(td: str, plan: str = PLAN_ONE) -> Path:
    repo = Path(td)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "docs").mkdir()
    (repo / "docs" / "PLAN.md").write_text(plan, encoding="utf-8")
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    _git(repo, "checkout", "-q", "-b", "feature/demo")
    return repo


def _fake_bin_dir(td: str) -> Path:
    """Isolated PATH directory that still resolves `#!/usr/bin/env python3` shebangs."""
    bindir = Path(td) / "bin"
    bindir.mkdir(exist_ok=True)
    if not (bindir / "python3").exists():
        (bindir / "python3").symlink_to(sys.executable)
    return bindir


def _logging_exe(path: Path, log: Path, extra: str = "") -> None:
    _write_exe(path, f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n{extra}")


def _semgrep_rule_structure(test: unittest.TestCase, text: str) -> list[dict]:
    """Deterministic, stdlib-only structural check of the semgrep rules YAML (indentation + required keys)."""
    rules: list[dict] = []
    cur: dict | None = None
    seen_root = False
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        test.assertNotIn("\t", line, f"line {n}: tab indentation")
        indent = len(line) - len(line.lstrip(" "))
        test.assertEqual(indent % 2, 0, f"line {n}: odd indentation {line!r}")
        if line == "rules:":
            seen_root = True
            continue
        test.assertTrue(seen_root, f"line {n}: content before `rules:`")
        m_id = re.match(r"^  - id: (\S+)$", line)
        if m_id:
            cur = {"id": m_id.group(1), "keys": {}, "line": n}
            rules.append(cur)
            continue
        m_key = re.match(r"^    ([A-Za-z][\w-]*):(?: (.*))?$", line)
        if m_key:
            test.assertIsNotNone(cur, f"line {n}: key outside a rule")
            cur["keys"][m_key.group(1)] = (m_key.group(2) or "").strip()
            continue
        test.assertGreaterEqual(indent, 6, f"line {n}: mis-indented nested content {line!r}")
        test.assertIsNotNone(cur, f"line {n}: nested content outside a rule")
    return rules

